//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const rpmRescueCreateParent = "create-unclaimed-shared-directory-0755"

type rpmRescueBackupReview struct {
	Action       string `json:"action"`
	ParentSHA256 string `json:"parent_and_siblings_sha256"`
	ChildSHA256  string `json:"existing_child_sha256,omitempty"`
	DefaultLabel string `json:"default_selinux_label"`
}

func (r rpmRescueBackupReview) valid() bool {
	return validSHA256(r.ParentSHA256) && strings.HasPrefix(r.DefaultLabel, "system_u:object_r:") && strings.HasSuffix(r.DefaultLabel, ":s0") &&
		(r.Action == rpmRescueCreateParent && r.ChildSHA256 == "" || r.Action == "retain-existing-shared-directory" && validSHA256(r.ChildSHA256))
}

type rpmRescueBackupNode struct {
	Inode    uint64
	Mode     uint32
	UID, GID uint32
}

// Compare kernel device numbers only within one boot, while the verified
// filesystem UUID and persistent inode bind observations across boots.
func rpmRescueBackupNodeOnVolume(st unix.Stat_t, volume uint64) (rpmRescueBackupNode, error) {
	if volume == 0 || st.Dev != volume {
		return rpmRescueBackupNode{}, errors.New("RPM rescue shared backup parent crosses the reviewed target volume")
	}
	return rpmRescueBackupNode{st.Ino, st.Mode, st.Uid, st.Gid}, nil
}

func rpmRescueBackupDirectory(d *pinnedServiceDirectory, volume uint64, exclude string) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstat(d.fd, &st); err != nil {
		return "", err
	}
	node, err := rpmRescueBackupNodeOnVolume(st, volume)
	if err != nil || node.Mode&unix.S_IFMT != unix.S_IFDIR || node.UID != 0 || node.GID != 0 || node.Mode&0022 != 0 {
		return "", errors.Join(errors.New("RPM rescue shared backup parent is unprotected"), err)
	}
	attributes, err := readNativeDescriptorAttributes(d.file)
	if err != nil {
		return "", err
	}
	names, err := d.file.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 4096 {
		return "", errors.Join(errors.New("RPM rescue shared backup parent exceeds its bound"), err)
	}
	entries := map[string]rpmRescueBackupNode{}
	for _, name := range names {
		if name == exclude {
			continue
		}
		if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return "", err
		}
		entry, err := rpmRescueBackupNodeOnVolume(st, volume)
		if err != nil {
			return "", err
		}
		entries[name] = entry
	}
	return nativeRPMStateDigest(struct {
		Directory  rpmRescueBackupNode
		Attributes []nativeDescriptorAttribute
		Children   map[string]rpmRescueBackupNode
	}{node, attributes, entries})
}

func observeRPMRescueBackup(ctx context.Context, state *nativeRPMStateObservation) (_ *rpmRescueBackupReview, result error) {
	if state == nil {
		return nil, errors.New("RPM rescue shared backup parent lacks installed headers")
	}
	owners := 0
	for _, h := range state.Headers {
		paths, err := nativeRPMHeaderPaths(h)
		if err != nil {
			return nil, err
		}
		for i, path := range paths {
			if path != "/var" {
				continue
			}
			name, err := nativeRPMQueryScalar(h, "NAME", true)
			status := h.Tags["FILESTATES"]
			if err != nil || name != "filesystem" || !status.Present || i >= len(status.Numbers) || status.Numbers[i] != 0 {
				return nil, errors.Join(errors.New("RPM rescue /var directory has an unexpected registered owner"), err)
			}
			owners++
		}
	}
	if owners != 1 {
		return nil, errors.New("RPM rescue /var directory has no unique registered owner")
	}
	var st unix.Stat_t
	if err := unix.Stat("/", &st); err != nil {
		return nil, err
	}
	parent, err := openExistingPinnedServiceDirectory("/var")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	fingerprint, err := rpmRescueBackupDirectory(parent, st.Dev, "backups")
	if err != nil {
		return nil, err
	}
	label, err := nativeUpdateReadCommand(ctx, "/usr/sbin/matchpathcon", "-n", "/var/backups")
	if err != nil || len(label) > 512 || !bytes.HasSuffix(label, []byte("\n")) || bytes.ContainsAny(bytes.TrimSuffix(label, []byte("\n")), "\n\r\x00") {
		return nil, errors.Join(errors.New("RPM rescue shared backup parent default label is unavailable"), err)
	}
	r := rpmRescueBackupReview{ParentSHA256: fingerprint, DefaultLabel: strings.TrimSuffix(string(label), "\n"), Action: rpmRescueCreateParent}
	if _, err := parent.root.Lstat("backups"); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		child, _, _, err := openAPKRemovalSourceBackupChild(ctx, parent, false)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(child)) }()
		r.Action = "retain-existing-shared-directory"
		r.ChildSHA256, err = rpmRescueBackupDirectory(child, st.Dev, "")
		if err != nil {
			return nil, err
		}
	}
	if !r.valid() {
		return nil, errors.New("RPM rescue shared backup parent action or label is invalid")
	}
	return &r, ctx.Err()
}

func prepareRPMRescueBackup(ctx context.Context, expected *rpmRescueBackupReview, state *nativeRPMStateObservation) (result error) {
	current, err := observeRPMRescueBackup(ctx, state)
	if err != nil || expected == nil || *current != *expected {
		return errors.Join(errors.New("approved RPM backup parent changed immediately before use"), err)
	}
	if current.Action != rpmRescueCreateParent {
		return nil
	}
	if state.StoppedPlugins == nil || !state.StoppedPlugins.BackupUnclaimed {
		return errors.New("RPM file or capability claims the proposed shared backup directory")
	}
	parent, err := openExistingPinnedServiceDirectory("/var")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	if err := unix.Mkdirat(parent.fd, "backups", 0755); err != nil {
		return err
	}
	child, _, _, err := openAPKRemovalSourceBackupChild(ctx, parent, false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(child)) }()
	if err := unix.Fchmod(child.fd, 0755); err != nil {
		return err
	}
	label := make([]byte, 512)
	n, err := unix.Fgetxattr(child.fd, "security.selinux", label)
	if err != nil {
		return err
	}
	if string(bytes.TrimRight(label[:n], "\x00")) != current.DefaultLabel {
		if err := unix.Fsetxattr(child.fd, "security.selinux", []byte(current.DefaultLabel+"\x00"), 0); err != nil {
			return err
		}
	}
	n, err = unix.Fgetxattr(child.fd, "security.selinux", label)
	if err != nil || string(bytes.TrimRight(label[:n], "\x00")) != current.DefaultLabel {
		return errors.Join(errors.New("new shared backup directory label differs"), err)
	}
	if err := errors.Join(child.sync(), parent.sync()); err != nil {
		return err
	}
	after, err := observeRPMRescueBackup(ctx, state)
	if err != nil || after.ParentSHA256 != expected.ParentSHA256 || after.DefaultLabel != expected.DefaultLabel || after.Action != "retain-existing-shared-directory" {
		return errors.Join(errors.New("new shared backup directory or its parent differs"), err)
	}
	names, err := child.file.Readdirnames(1)
	if !errors.Is(err, io.EOF) || len(names) != 0 {
		return errors.Join(errors.New("new shared backup directory is not empty"), err)
	}
	return ctx.Err()
}
