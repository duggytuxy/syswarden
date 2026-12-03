//go:build linux

package system

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const apkDirectoryWitnessKey = "/etc/apk-source-directory-witness.pub"
const apkDirectoryWitnessSchema = "syswarden-apk-independent-kernel-installation/v1"
const apkDirectoryPublicArchive = "8a0b3d6da3a3d409d47aafd932181a7321ed881e249dbe10e04ccbfdc8c9425a"

type apkDirectoryWitnessEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"ed25519_signature"`
}
type apkWitnessScriptOpen struct {
	TID    int64  `json:"tid"`
	Mask   uint64 `json:"mask"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Path   string `json:"path"`
	SHA256 string `json:"script_sha256"`
	Type   int32  `json:"handle_type"`
	Handle []byte `json:"handle"`
}
type apkSignedKernelWitness struct {
	Schema       string                 `json:"schema"`
	Before       string                 `json:"before_sha256"`
	After        string                 `json:"after_sha256"`
	Volume       string                 `json:"filesystem_uuid"`
	Source       string                 `json:"source_archive_sha256"`
	ArchivePath  string                 `json:"source_archive_path"`
	Transcript   string                 `json:"transcript_sha256"`
	LoginUID     string                 `json:"audit_login_uid"`
	StatusBefore string                 `json:"audit_status_before"`
	StatusAfter  string                 `json:"audit_status_after"`
	AuditRules   string                 `json:"audit_rules"`
	Audit        []string               `json:"audit_records"`
	Script       []apkWitnessScriptOpen `json:"fanotify_open_events"`
	Create       [][]byte               `json:"fanotify_create_events"`
}
type apkSourceWitnessResult struct {
	Issuer          string    `json:"original_issuer_sha256"`
	Evidence        string    `json:"signed_envelope_sha256"`
	SourceScriptTID int64     `json:"measured_preinstall_tid"`
	Creators        [3]int64  `json:"mkdir_tids"`
	Serials         [3]uint64 `json:"successful_mkdir_audit_serials"`
}
type apkWitnessReferences struct {
	ParentInodes    [3]uint64
	ParentHandles   [3]string
	APKBIN, BusyBox uint64
	FSID            []byte
}

func readAPKDirectoryWitness(before, after debHistoryVolume, path string, h apkDirectoryHistory) (apkSourceWitnessResult, error) {
	var zero apkSourceWitnessResult
	original, key, err := before.file(apkDirectoryWitnessKey, 0644, 1024)
	if err != nil {
		return zero, errors.Join(errors.New("original installation lacks its pre-enrolled independent witness"), err)
	}
	current, other, err := after.file(apkDirectoryWitnessKey, 0644, 1024)
	if err != nil || !debHistorySameOriginal(original, current) || !bytes.Equal(key, other) {
		return zero, errors.New("original evidence issuer changed across installation")
	}
	public, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(key), "\n"))
	if err != nil || len(public) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(public)+"\n" != string(key) {
		return zero, errors.New("invalid enrolled Ed25519 witness public key")
	}
	f, err := openDEBFinishOriginal(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	info, err := inspectDEBFinishFile(f, 0600, 4<<20)
	if err != nil {
		return zero, err
	}
	wire, err := io.ReadAll(io.NewSectionReader(f, 0, info.Bytes+1))
	if err != nil || int64(len(wire)) != info.Bytes || apkTransitionDigest(wire) != info.SHA256 {
		return zero, errors.New("independent installation evidence changed during inspection")
	}
	var packet apkDirectoryWitnessEnvelope
	if decodeAPKTransitionJSON(wire, &packet) != nil || len(packet.Payload) == 0 || !ed25519.Verify(public, packet.Payload, packet.Signature) {
		return zero, errors.New("installation witness signature does not match the pre-existing independent issuer")
	}
	var witness apkSignedKernelWitness
	if decodeAPKTransitionJSON(packet.Payload, &witness) != nil || witness.Schema != apkDirectoryWitnessSchema || witness.Before != h.Before || witness.After != h.After || witness.Volume != h.Volume || witness.Source != apkDirectoryPublicArchive || witness.Transcript != h.LogSHA256 || len(witness.Audit) == 0 || len(witness.Audit) > 16384 || len(witness.Script) > 32 || len(witness.Create) > 128 {
		return zero, errors.New("independent kernel witness belongs to a different or unsupported installation")
	}
	source, _, err := after.file(witness.ArchivePath, 0600, maximumAPKExecutionHelperBytes)
	if err != nil || source.SHA256 != witness.Source {
		return zero, errors.New("original APK in the independently observed native command is missing or different")
	}
	var refs apkWitnessReferences
	for i, name := range []string{"/sbin/apk", "/bin/busybox"} {
		prior, _, err := before.file(name, 0755, 16<<20)
		if err != nil {
			return zero, err
		}
		present, _, err := after.file(name, 0755, 16<<20)
		if err != nil || !debHistorySameOriginal(prior, present) {
			return zero, errors.New("historical installer or shell changed across the independent observation")
		}
		if i == 0 {
			refs.APKBIN = prior.Generation.Inode
		} else {
			refs.BusyBox = prior.Generation.Inode
		}
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(after.root.Fd()), &fs); err != nil {
		return zero, err
	}
	refs.FSID, err = binary.Append(nil, binary.LittleEndian, fs.Fsid)
	if err != nil {
		return zero, err
	}
	for i, n := range apkHistoryDirectoryNames {
		holder, err := after.open(filepath.Dir(n))
		if err != nil {
			return zero, err
		}
		reference, genErr := debFinishFileGeneration(holder)
		if err := errors.Join(genErr, holder.Close()); err != nil {
			return zero, err
		}
		refs.ParentHandles[i], refs.ParentInodes[i] = reference.Generation.HandleSHA256, reference.Inode
	}
	out, err := verifyAPKDirectoryKernelEvents(witness, h, refs)
	if err != nil {
		return zero, err
	}
	out.Issuer, out.Evidence = apkTransitionDigest(public), info.SHA256
	return out, nil
}

// Only the AMD64 ext4 type-1 inode/generation handle is accepted. Its encoding
// matches the file descriptors held in both the after backup and the live root.
func apkKernelHandle(data []byte) (string, uint64, error) {
	if len(data) != 8 {
		return "", 0, errors.New("unsupported ext4 kernel file handle")
	}
	raw, err := apkExecutionJSON(struct {
		Type int32  `json:"type"`
		Data []byte `json:"data"`
	}{1, data})
	if err != nil {
		return "", 0, err
	}
	return apkTransitionDigest(raw), uint64(binary.LittleEndian.Uint32(data)), nil
}

type apkKernelCreate struct {
	actor                int64
	name, parent, object string
	parentInode, inode   uint64
}

func apkKernelCreateRecord(raw, fsid []byte) (out apkKernelCreate, err error) {
	bad := errors.New("invalid kernel directory creation notification")
	if len(raw) < 24+28+28 || len(raw) > 512 || int(binary.LittleEndian.Uint32(raw)) != len(raw) || raw[4] != 3 || raw[5] != 0 || binary.LittleEndian.Uint16(raw[6:]) != 24 || binary.LittleEndian.Uint64(raw[8:]) != unix.FAN_ONDIR|unix.FAN_CREATE || binary.LittleEndian.Uint32(raw[16:]) != 0xffffffff {
		return out, bad
	}
	out.actor = int64(binary.LittleEndian.Uint32(raw[20:]))
	if out.actor <= 0 || out.actor > 1<<30 {
		return out, bad
	}
	remaining := raw[24:]
	for _, kind := range []byte{unix.FAN_EVENT_INFO_TYPE_DFID_NAME, unix.FAN_EVENT_INFO_TYPE_FID} {
		if len(remaining) < 28 || remaining[0] != kind || remaining[1] != 0 {
			return out, bad
		}
		n := int(binary.LittleEndian.Uint16(remaining[2:]))
		if n < 28 || n > len(remaining) || n%4 != 0 || !bytes.Equal(remaining[4:12], fsid) || binary.LittleEndian.Uint32(remaining[12:]) != 8 || binary.LittleEndian.Uint32(remaining[16:]) != 1 {
			return out, bad
		}
		handle, ino, e := apkKernelHandle(remaining[20:28])
		if e != nil || ino == 0 {
			return out, bad
		}
		if kind == unix.FAN_EVENT_INFO_TYPE_DFID_NAME {
			tail := remaining[28:n]
			end := bytes.IndexByte(tail, 0)
			if end <= 0 || n != (28+end+1+3)&^3 || !bytes.Equal(tail[end:], make([]byte, len(tail)-end)) {
				return out, bad
			}
			out.name = string(tail[:end])
			if filepath.Base(out.name) != out.name || out.name == "." || out.name == ".." {
				return out, bad
			}
			out.parent, out.parentInode = handle, ino
		} else {
			if n != 28 {
				return out, bad
			}
			out.object, out.inode = handle, ino
		}
		remaining = remaining[n:]
	}
	if len(remaining) != 0 {
		return out, bad
	}
	return out, nil
}

func apkWitnessTargets(w apkSignedKernelWitness, h apkDirectoryHistory, r apkWitnessReferences) (out [3]apkKernelCreate, err error) {
	for _, raw := range w.Create {
		e, err := apkKernelCreateRecord(raw, r.FSID)
		if err != nil {
			return out, err
		}
		for i, name := range apkHistoryDirectoryNames {
			if e.name == filepath.Base(name) && e.parent == r.ParentHandles[i] {
				if out[i].actor != 0 || e.parentInode != r.ParentInodes[i] || e.inode != h.Directories[i].Inode || e.object != h.Directories[i].Generation.HandleSHA256 {
					return out, fmt.Errorf("independent kernel notification has a different or repeated creator generation for %s", name)
				}
				out[i] = e
			}
		}
	}
	for _, e := range out {
		if e.actor == 0 {
			return out, errors.New("missing independent kernel notification for an original directory")
		}
	}
	return out, nil
}
