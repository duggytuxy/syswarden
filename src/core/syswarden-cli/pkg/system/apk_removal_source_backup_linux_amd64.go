//go:build linux && amd64

package system

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalSourceBackupParent = "/var/backups"
const apkRemovalSourceBackupPrefix = "syswarden-apk-removal-source-v1-"
const apkRemovalSourceBackupSchema = "syswarden-apk-removal-source-backup/v1"

var apkRemovalSourceBackupNames = []string{"launch-source", "manifest.json", "manifest.sig", "source-intent.json", "source.apk"}

// The original pre-exec owner creates a new private backup only. Neither this
// owner nor the exec continuation can delete or adopt an existing backup name.
// Partial creation is retained and reported separately from active product
// state and from the archival removal transaction namespace.
type apkRemovalSourceBackup struct {
	operationMu                       sync.Mutex
	owner                             *apkRemovalSourceBackup
	parent, directory                 *pinnedServiceDirectory
	parentIdentity, directoryIdentity apkTransitionIdentity
	files                             map[string]*os.File
	identities                        map[string]nativeActivationRuntimeFile
	original                          *authenticatedAPKCandidate
	startup                           *apkRemovalStartupCustody
	creator                           apkNativeProcess
	entry                             apkRemovalKeeperEntryPacket
	leaf                              string
	created, ready, attempted, closed bool
	sharedParentCreated               bool
}

type apkRemovalSourceBackupIntent struct {
	Schema                    string           `json:"schema"`
	Purpose                   string           `json:"purpose"`
	BootID                    string           `json:"boot_id"`
	Creator                   apkNativeProcess `json:"creator"`
	Version                   string           `json:"version"`
	Artifact                  updateArtifact   `json:"artifact"`
	ManifestSHA256            string           `json:"manifest_sha256"`
	SignatureSHA256           string           `json:"signature_sha256"`
	CLISHA256                 string           `json:"cli_sha256"`
	InstalledOriginAdmitted   bool             `json:"installed_origin_admitted"`
	MutationAuthorized        bool             `json:"mutation_authorized"`
	RetainedPrivateBackup     bool             `json:"retained_private_backup"`
	CreatedSharedBackupParent bool             `json:"created_shared_backup_parent"`
}

func openAPKRemovalSourceBackupParent(ctx context.Context, create bool) (*pinnedServiceDirectory, apkTransitionIdentity, bool, error) {
	var empty apkTransitionIdentity
	if ctx == nil {
		return nil, empty, false, errors.New("APK backup parent requires a live context")
	}
	if err := ctx.Err(); err != nil {
		return nil, empty, false, err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, empty, false, err
	}
	defer root.Close()
	var originalVar os.FileInfo
	for _, name := range []string{".", "var"} {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, empty, false, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode().Perm()&0022 != 0 || st.Uid != 0 || st.Gid != 0 {
			return nil, empty, false, errors.New("APK signed-source backup ancestry is not existing protected root custody")
		}
		if name == "var" {
			originalVar = info
		}
	}
	parent, err := openExistingPinnedServiceDirectory("/var")
	if err != nil {
		return nil, empty, false, err
	}
	defer parent.close()
	heldVar, err := parent.file.Stat()
	if err != nil || !os.SameFile(originalVar, heldVar) {
		return nil, empty, false, errors.Join(errors.New("APK backup original /var parent changed"), err)
	}
	return openAPKRemovalSourceBackupChild(ctx, parent, create)
}

// This helper has no path input. Production supplies the already authenticated
// /var owner. An exclusively created shared parent is retained permanently and
// is never adopted as a product-owned removal target.
func openAPKRemovalSourceBackupChild(ctx context.Context, parent *pinnedServiceDirectory, create bool) (_ *pinnedServiceDirectory, _ apkTransitionIdentity, created bool, result error) {
	var empty apkTransitionIdentity
	if ctx == nil || parent == nil || parent.root == nil || parent.file == nil {
		return nil, empty, false, errors.New("APK backup child lacks original parent custody")
	}
	if err := ctx.Err(); err != nil {
		return nil, empty, false, err
	}
	before, err := parent.root.Lstat("backups")
	if errors.Is(err, os.ErrNotExist) && create {
		if err := createAPKRemovalSharedBackupParent(ctx, parent); err != nil {
			return nil, empty, false, err
		}
		created = true
		defer func() {
			if result != nil {
				result = errors.Join(result, errors.New("APK preparation retained newly created shared parent /var/backups"))
			}
		}()
		if err := parent.sync(); err != nil {
			return nil, empty, true, err
		}
		before, err = parent.root.Lstat("backups")
	}
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(before) {
		return nil, empty, created, errors.Join(errors.New("APK shared backup parent is absent or unsafe"), err)
	}
	fd, err := unix.Openat(parent.fd, "backups", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, empty, created, err
	}
	file := os.NewFile(uintptr(fd), "apk-retained-shared-backup-parent")
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return nil, empty, created, errors.Join(err, file.Close())
	}
	backup := &pinnedServiceDirectory{root: root, file: file, fd: fd}
	info, statErr := file.Stat()
	named, namedErr := parent.root.Lstat("backups")
	if statErr != nil || namedErr != nil || !os.SameFile(before, info) || !os.SameFile(info, named) || apkTransitionStat(before.Sys().(*syscall.Stat_t)) != apkTransitionStat(named.Sys().(*syscall.Stat_t)) {
		backup.close()
		return nil, empty, created, errors.Join(errors.New("APK shared backup parent changed while opening"), statErr, namedErr)
	}
	return backup, apkTransitionStat(info.Sys().(*syscall.Stat_t)), created, nil
}

func createAPKRemovalSharedBackupParent(ctx context.Context, parent *pinnedServiceDirectory) error {
	if ctx == nil || parent == nil || parent.file == nil || parent.root == nil {
		return errors.New("APK backup parent creation lacks its original retained parent")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A competing creation is a refusal. It never becomes an adoption path.
	return unix.Mkdirat(parent.fd, "backups", 0755)
}

func prepareAPKRemovalSourceBackup(ctx context.Context, original *authenticatedAPKCandidate, selected apkRemovalNativeIdentity, inputs []apkRemovalRuntimeBinding) (owned *apkRemovalSourceBackup, result error) {
	if ctx == nil || original == nil || original.file == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK source backup requires original root signed-archive custody")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK source backup requires a finite preparation deadline")
	}
	creator, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	installed, statErr := root.Lstat("opt/syswarden/bin/syswarden-cli")
	closeErr := root.Close()
	if statErr != nil || closeErr != nil || !installed.Mode().IsRegular() || apkTransitionStat(installed.Sys().(*syscall.Stat_t)) != creator.Executable.Identity {
		return nil, errors.Join(errors.New("APK source handoff must replace the actual current installed CLI image"), statErr, closeErr)
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return nil, err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		return nil, err
	}
	p := apkRemovalKeeperEntryPacket{Schema: apkRemovalKeeperEntrySchema, Challenge: challenge, BootID: boot, Outside: creator, Source: creator.Executable, Selected: selected, Inputs: append([]apkRemovalRuntimeBinding(nil), inputs...), Version: original.version, Manifest: bytes.Clone(original.manifest), Signature: bytes.Clone(original.signature)}
	for _, input := range inputs {
		if input.Path == "/sbin/apk" {
			p.Native = input.File
		}
	}
	verified, err := apkRemovalKeeperEntryCandidate(ctx, p, original.file)
	if err != nil || verified.artifact != original.artifact || verified.target != original.target || creator.Executable.SHA256 != original.cliSHA256 {
		return nil, errors.Join(errors.New("APK source handoff differs from its compiled-trust signed archive"), err)
	}
	inventory, _, err := readAPKTransitionInventory(ctx, verified.file)
	if err != nil {
		return nil, err
	}
	found := 0
	for _, member := range inventory {
		if member.Stream == "apk-data" && member.Path == "opt/syswarden/bin/syswarden-cli" && !member.Directory {
			if member.SHA256 != creator.Executable.SHA256 || member.Size != creator.Executable.Identity.Size {
				return nil, errors.New("APK running CLI is not the exact signed archive source member")
			}
			found++
		}
	}
	if found != 1 {
		return nil, errors.New("APK signed source archive lacks exactly one CLI member")
	}
	// Full signed inventory and startup checks precede all backup creation.
	s := &apkRemovalSourceBackup{owner: nil, original: verified, creator: creator, entry: p, files: map[string]*os.File{}, identities: map[string]nativeActivationRuntimeFile{}}
	s.owner = s
	defer func() {
		if result != nil {
			if s.sharedParentCreated {
				result = errors.Join(result, errors.New("APK preparation retained newly created shared parent /var/backups"))
			}
			if s.created {
				owned = s
				result = errors.Join(result, fmt.Errorf("APK signed-source preparation retained private backup %s", s.BackupPath()))
			} else {
				result = errors.Join(result, s.Close())
				owned = nil
			}
		}
	}()
	s.startup, err = inspectAPKRemovalStartup(ctx, "/", inputs)
	if err != nil {
		return nil, err
	}
	s.parent, s.parentIdentity, s.sharedParentCreated, err = openAPKRemovalSourceBackupParent(ctx, true)
	if err != nil {
		return nil, err
	}
	random, err := apkRemovalDispatchChallenge()
	if err != nil {
		return nil, err
	}
	s.leaf = apkRemovalSourceBackupPrefix + random
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(s.parent.fd, s.leaf, 0700); err != nil {
		return nil, err
	}
	s.created = true
	owned = s
	fd, err := unix.Openat(s.parent.fd, s.leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return s, err
	}
	file := os.NewFile(uintptr(fd), "apk-created-source-backup-directory")
	openedRoot, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return s, errors.Join(err, file.Close())
	}
	s.directory = &pinnedServiceDirectory{root: openedRoot, file: file, fd: fd}
	if err := s.parent.sync(); err != nil {
		return s, err
	}
	intent := apkRemovalSourceBackupIntent{Schema: apkRemovalSourceBackupSchema, Purpose: "retained-signed-launch-source-only", BootID: boot, Creator: creator, Version: verified.version, Artifact: verified.artifact, ManifestSHA256: apkTransitionDigest(verified.manifest), SignatureSHA256: apkTransitionDigest(verified.signature), CLISHA256: creator.Executable.SHA256, RetainedPrivateBackup: true, CreatedSharedBackupParent: s.sharedParentCreated}
	raw, err := apkExecutionJSON(intent)
	if err != nil {
		return s, err
	}
	if err := s.writeNew(ctx, "source-intent.json", bytes.NewReader(raw), int64(len(raw)), 0400); err != nil {
		return s, err
	}
	for _, item := range []struct {
		name string
		raw  []byte
	}{{"manifest.json", verified.manifest}, {"manifest.sig", verified.signature}} {
		if err := s.writeNew(ctx, item.name, bytes.NewReader(item.raw), int64(len(item.raw)), 0400); err != nil {
			return s, err
		}
	}
	if err := s.writeNew(ctx, "source.apk", io.NewSectionReader(verified.file, 0, verified.artifact.Size), verified.artifact.Size, 0400); err != nil {
		return s, err
	}
	if _, err := verifyAPKRemovalReleaseDescriptor(ctx, s.files["source.apk"], verified.artifact); err != nil {
		return s, err
	}
	var cli bytes.Buffer
	_, err = readAuthenticatedAPKObserved(ctx, s.files["source.apk"], func(stream, name string, header *tar.Header) (io.Writer, error) {
		if stream == "apk-data" && name == "opt/syswarden/bin/syswarden-cli" {
			if header.Size != creator.Executable.Identity.Size || header.Size < 64 || header.Size > maximumAPKExecutionHelperBytes || cli.Len() != 0 {
				return nil, errors.New("APK source extraction has an ambiguous or oversized CLI member")
			}
			return &cli, nil
		}
		return io.Discard, nil
	})
	if err != nil || apkTransitionDigest(cli.Bytes()) != creator.Executable.SHA256 {
		return s, errors.Join(errors.New("APK copied source archive differs from the signed CLI member"), err)
	}
	if err := s.writeNew(ctx, "launch-source", bytes.NewReader(cli.Bytes()), int64(cli.Len()), 0500); err != nil {
		return s, err
	}
	s.entry.Source = s.identities["launch-source"]
	if err := attestAPKRemovalChildExecutable(s.files["launch-source"], s.entry.Source); err != nil {
		return s, err
	}
	info, err := s.directory.file.Stat()
	if err != nil {
		return s, err
	}
	s.directoryIdentity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	s.ready = true
	if err := s.Revalidate(ctx); err != nil {
		return s, err
	}
	return s, nil
}

func (s *apkRemovalSourceBackup) BackupPath() string {
	if s == nil || !s.created || !strings.HasPrefix(s.leaf, apkRemovalSourceBackupPrefix) || !validSHA256(strings.TrimPrefix(s.leaf, apkRemovalSourceBackupPrefix)) {
		return ""
	}
	return filepath.Join(apkRemovalSourceBackupParent, s.leaf)
}

func (s *apkRemovalSourceBackup) writeNew(ctx context.Context, name string, reader io.Reader, size int64, mode os.FileMode) error {
	if s == nil || s.owner != s || s.closed || !s.created || s.directory == nil || ctx == nil || size <= 0 || size > maxPackageBytes || s.files[name] != nil {
		return errors.New("APK source backup write lacks its original bounded creation owner")
	}
	allowed := false
	for _, leaf := range apkRemovalSourceBackupNames {
		allowed = allowed || leaf == name
	}
	expectedMode := os.FileMode(0400)
	if name == "launch-source" {
		expectedMode = 0500
	}
	if !allowed || mode != expectedMode {
		return errors.New("APK source backup leaf or mode is outside the fixed inventory")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := s.directory.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	var copyErr error
	for remaining := size; remaining > 0; {
		if copyErr = ctx.Err(); copyErr != nil {
			break
		}
		count := min(remaining, int64(64<<10))
		n, err := io.CopyN(file, reader, count)
		remaining -= n
		if err != nil || n != count {
			copyErr = errors.Join(err, io.ErrShortWrite)
			break
		}
	}
	if err := errors.Join(copyErr, file.Sync(), file.Close(), s.directory.sync()); err != nil {
		return err
	}
	read, err := s.directory.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	s.files[name] = read
	var identity nativeActivationRuntimeFile
	if name == "source.apk" {
		info, statErr := read.Stat()
		if statErr != nil {
			return statErr
		}
		identity = nativeActivationRuntimeFile{Identity: apkTransitionStat(info.Sys().(*syscall.Stat_t)), SHA256: s.original.artifact.SHA256}
	} else {
		identity, err = historicalNativeFile(read)
	}
	if err != nil {
		return err
	}
	if identity.Identity.Mode != unix.S_IFREG|uint32(mode) || identity.Identity.UID != 0 || identity.Identity.GID != 0 || identity.Identity.Links != 1 || identity.Identity.Size != size {
		return errors.New("APK source backup created file metadata differs")
	}
	s.identities[name] = identity
	return ctx.Err()
}

func (s *apkRemovalSourceBackup) Revalidate(ctx context.Context) error {
	if s == nil {
		return errors.New("APK source backup lacks its original complete owner")
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	return s.check(ctx)
}

func (s *apkRemovalSourceBackup) check(ctx context.Context) error {
	if s == nil || s.owner != s || s.closed || !s.ready || s.parent == nil || s.directory == nil || s.startup == nil || ctx == nil {
		return errors.New("APK source backup lacks its original complete owner")
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != s.creator {
		return errors.Join(errors.New("APK source backup original caller changed before exec"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != s.entry.BootID {
		return errors.Join(errors.New("APK source backup boot changed before exec"), err)
	}
	parent, err := s.parent.file.Stat()
	namedParent, pathErr := os.Lstat(apkRemovalSourceBackupParent)
	if err != nil || pathErr != nil || !apkLauncherSameParent(apkTransitionStat(parent.Sys().(*syscall.Stat_t)), s.parentIdentity) || !apkLauncherSameParent(apkTransitionStat(namedParent.Sys().(*syscall.Stat_t)), s.parentIdentity) {
		return errors.Join(errors.New("APK source backup parent changed"), err, pathErr)
	}
	info, err := s.directory.file.Stat()
	named, namedErr := s.parent.root.Lstat(s.leaf)
	if err != nil || namedErr != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != s.directoryIdentity || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != s.directoryIdentity || s.directoryIdentity.Mode != unix.S_IFDIR|0700 || s.directoryIdentity.UID != 0 || s.directoryIdentity.GID != 0 {
		return errors.Join(errors.New("APK original source backup directory changed"), err, namedErr)
	}
	reader, err := s.directory.root.Open(".")
	if err != nil {
		return err
	}
	names, listErr := reader.Readdirnames(6)
	closeErr := reader.Close()
	sort.Strings(names)
	if listErr != nil && listErr != io.EOF || closeErr != nil || !reflect.DeepEqual(names, apkRemovalSourceBackupNames) {
		return errors.Join(errors.New("APK source backup exact namespace changed"), listErr, closeErr)
	}
	for _, name := range apkRemovalSourceBackupNames {
		file, identity := s.files[name], s.identities[name]
		if file == nil {
			return errors.New("APK source backup lost an original descriptor")
		}
		actual, err := file.Stat()
		named, namedErr := s.directory.root.Lstat(name)
		if err != nil || namedErr != nil || apkTransitionStat(actual.Sys().(*syscall.Stat_t)) != identity.Identity || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != identity.Identity {
			return errors.Join(errors.New("APK source backup descriptor or name changed"), err, namedErr)
		}
		if name != "source.apk" {
			observed, err := historicalNativeFile(file)
			if err != nil || observed != identity {
				return errors.Join(errors.New("APK source backup retained bytes changed"), err)
			}
		}
	}
	if _, err := apkRemovalKeeperEntryCandidate(ctx, s.entry, s.files["source.apk"]); err != nil {
		return err
	}
	if err := attestAPKRemovalChildExecutable(s.files["launch-source"], s.entry.Source); err != nil {
		return err
	}
	return s.startup.Revalidate(ctx)
}

func (s *apkRemovalSourceBackup) Close() error {
	if s == nil {
		return nil
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	if s.owner != s {
		return errors.New("APK copied source backup owner cannot close original references")
	}
	if s.closed {
		return nil
	}
	s.closed = true
	var result error
	for _, file := range s.files {
		result = errors.Join(result, file.Close())
	}
	if s.startup != nil {
		result = errors.Join(result, s.startup.Close())
	}
	if s.directory != nil {
		s.directory.close()
	}
	if s.parent != nil {
		s.parent.close()
	}
	return result
}
