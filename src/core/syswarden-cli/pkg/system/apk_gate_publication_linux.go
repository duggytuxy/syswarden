//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkGatePublicationSchema = "syswarden-apk-gate-publication/v1"

type apkGateBirth struct {
	Seconds     int64  `json:"seconds"`
	Nanoseconds uint32 `json:"nanoseconds"`
}

type apkGatePublication struct {
	Name      string                 `json:"name"`
	Parent    apkTransitionIdentity  `json:"parent"`
	Anonymous apkTransitionHostEntry `json:"anonymous"`
	Birth     apkGateBirth           `json:"birth"`
}

type apkGatePublicationIntent struct {
	Schema         string                      `json:"schema"`
	PlanSHA256     string                      `json:"plan_sha256"`
	ApprovalSHA256 string                      `json:"approval_sha256"`
	Helper         nativeActivationRuntimeFile `json:"helper"`
	Coordinator    apkNativeProcess            `json:"coordinator"`
	Dispatcher     apkGatePublication          `json:"dispatcher"`
	Hook           apkGatePublication          `json:"hook"`
}

type apkAnonymousGate struct {
	parent      *pinnedServiceDirectory
	file        *os.File
	publication apkGatePublication
	mode        os.FileMode
}

func apkGateBirthOf(file *os.File) (apkGateBirth, error) {
	var stat unix.Statx_t
	if file == nil {
		return apkGateBirth{}, errors.New("APK publication has no held inode")
	}
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME, &stat); err != nil {
		return apkGateBirth{}, err
	}
	if stat.Mask&unix.STATX_BTIME == 0 || stat.Btime.Sec <= 0 || stat.Btime.Nsec >= 1e9 {
		return apkGateBirth{}, errors.New("APK gate publication requires a filesystem with exact inode birth evidence")
	}
	return apkGateBirth{stat.Btime.Sec, stat.Btime.Nsec}, nil
}

func verifyAPKPublicationParent(directory *pinnedServiceDirectory, original apkTransitionIdentity) error {
	if directory == nil || directory.file == nil || directory.root == nil {
		return errors.New("APK gate parent custody is unavailable")
	}
	held, err := directory.file.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(directory.file.Name())
	if err != nil {
		return err
	}
	rooted, err := directory.root.Stat(".")
	if err != nil {
		return err
	}
	for _, info := range []os.FileInfo{held, named, rooted} {
		actual, err := apkLauncherIdentity(info)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || int64(actual.UID) != int64(os.Geteuid()) || int64(actual.GID) != int64(os.Getegid()) || !apkLauncherSameParent(actual, original) {
			return errors.Join(errors.New("APK gate publication parent changed"), err)
		}
	}
	return nil
}

// The stage has no filesystem name. Only its held inode and original parent
// can later be linked after the complete publication intent is durably written.
func stageAPKAnonymousGate(ctx context.Context, directory *pinnedServiceDirectory, name string, body []byte, mode os.FileMode) (_ *apkAnonymousGate, result error) {
	allowed := name == "active-hook" && mode == 0700 || name == apkTransitionGateName && mode == 0755 || name == apkManagedHookName && mode == 0755 && string(body) == apkRecoveryHookSource
	if ctx == nil || directory == nil || !allowed || len(body) == 0 || len(body) > 8192 {
		return nil, errors.New("APK anonymous gate proposal is invalid")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parentInfo, err := directory.file.Stat()
	if err != nil {
		return nil, err
	}
	parent, err := apkLauncherIdentity(parentInfo)
	if err != nil {
		return nil, err
	}
	if err := verifyAPKPublicationParent(directory, parent); err != nil {
		return nil, err
	}
	if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(errors.New("APK gate target already exists or is ambiguous"), err)
	}
	fd, err := unix.Openat(directory.fd, ".", unix.O_RDWR|unix.O_CLOEXEC|unix.O_TMPFILE, 0600)
	if err != nil {
		return nil, fmt.Errorf("APK gate anonymous publication is unavailable: %w", err)
	}
	file := os.NewFile(uintptr(fd), "apk-anonymous-gate")
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	if n, err := file.Write(body); err != nil || n != len(body) {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	if err := errors.Join(file.Chown(os.Geteuid(), os.Getegid()), file.Chmod(mode), file.Sync()); err != nil {
		return nil, err
	}
	before, err := file.Stat()
	if err != nil {
		return nil, err
	}
	identity, err := apkLauncherIdentity(before)
	if err != nil {
		return nil, err
	}
	if identity.Links != 0 || identity.Mode != syscall.S_IFREG|uint32(mode) || int64(identity.UID) != int64(os.Geteuid()) || int64(identity.GID) != int64(os.Getegid()) || identity.Size != int64(len(body)) {
		return nil, errors.New("APK anonymous gate metadata differs from its proposal")
	}
	birth, err := apkGateBirthOf(file)
	if err != nil {
		return nil, err
	}
	data := make([]byte, len(body))
	if _, err := file.ReadAt(data, 0); err != nil || !bytes.Equal(data, body) {
		return nil, errors.Join(errors.New("APK anonymous gate bytes changed"), err)
	}
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	confirmed, err := apkLauncherIdentity(after)
	if err != nil || identity != confirmed {
		return nil, errors.Join(errors.New("APK anonymous gate changed during capture"), err)
	}
	if err := verifyAPKPublicationParent(directory, parent); err != nil {
		return nil, err
	}
	return &apkAnonymousGate{directory, file, apkGatePublication{name, parent, apkTransitionHostEntry{Path: name, Identity: identity, Content: append([]byte(nil), body...)}, birth}, mode}, ctx.Err()
}

func (stage *apkAnonymousGate) Close() error {
	if stage == nil || stage.file == nil {
		return nil
	}
	err := stage.file.Close()
	stage.file = nil
	return err
}

func matchAPKGatePublication(actual apkTransitionHostEntry, birth apkGateBirth, publication apkGatePublication) bool {
	if actual.Path != publication.Name || actual.Absent || actual.LinkTarget != "" || birth != publication.Birth || actual.Identity.Links != 1 || publication.Anonymous.Identity.Links != 0 {
		return false
	}
	normalized := actual
	normalized.Identity.Links = 0
	normalized.Identity.ChangedSec = publication.Anonymous.Identity.ChangedSec
	normalized.Identity.ChangedNS = publication.Anonymous.Identity.ChangedNS
	return reflect.DeepEqual(normalized, publication.Anonymous)
}

// Linking is exclusive. A crash leaves either no named gate or the one inode
// whose birth and complete bytes were recorded before this operation.
func (stage *apkAnonymousGate) Publish(ctx context.Context, journal *pinnedServiceDirectory, intentSHA string) (apkTransitionHostEntry, error) {
	var empty apkTransitionHostEntry
	if ctx == nil || stage == nil || stage.file == nil {
		return empty, errors.New("APK gate publication lost its held stage")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if journal == nil || !validSHA256(intentSHA) {
		return empty, errors.New("APK publication requires durable inode intent")
	}
	raw, err := readAPKTransitionBytes(journal, "native-gate-publication.json", 32768)
	var intent apkGatePublicationIntent
	if err != nil || apkTransitionDigest(raw) != intentSHA || decodeAPKTransitionJSON(raw, &intent) != nil || intent.Schema != apkGatePublicationSchema || (!reflect.DeepEqual(stage.publication, intent.Dispatcher) && !reflect.DeepEqual(stage.publication, intent.Hook)) {
		return empty, errors.Join(errors.New("APK durable gate publication intent changed"), err)
	}
	if err := verifyAPKPublicationParent(stage.parent, stage.publication.Parent); err != nil {
		return empty, err
	}
	current, err := stage.file.Stat()
	if err != nil {
		return empty, err
	}
	identity, err := apkLauncherIdentity(current)
	if err != nil || identity != stage.publication.Anonymous.Identity {
		return empty, errors.Join(errors.New("APK staged gate identity changed before publication"), err)
	}
	birth, err := apkGateBirthOf(stage.file)
	if err != nil || birth != stage.publication.Birth {
		return empty, errors.Join(errors.New("APK staged gate birth changed before publication"), err)
	}
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", stage.file.Fd()), stage.parent.fd, stage.publication.Name, unix.AT_SYMLINK_FOLLOW); err != nil {
		return empty, err
	}
	if err := stage.parent.sync(); err != nil {
		return empty, err
	}
	actual, err := readAPKNativeHookMode(stage.parent.root, stage.publication.Name, stage.mode)
	if err != nil {
		return empty, err
	}
	if !matchAPKGatePublication(actual, birth, stage.publication) {
		return empty, errors.New("APK linked gate differs from its durable anonymous authority")
	}
	if err := verifyAPKPublicationParent(stage.parent, stage.publication.Parent); err != nil {
		return empty, err
	}
	return actual, ctx.Err()
}

func publishAPKHistoricalGates(ctx context.Context, journal, parent, hooks *pinnedServiceDirectory, record apkNativeHandoffRecord, body []byte) (_ apkNativeHandoffRecord, result error) {
	if ctx == nil || journal == nil || !validAPKNativeHandoffRecord(record) || !validSHA256(record.PlanSHA256) || !validSHA256(record.ApprovalSHA256) || !validSHA256(record.Helper.SHA256) || record.Coordinator.PID != os.Getpid() {
		return apkNativeHandoffRecord{}, errors.New("APK historical gate publication authority is incomplete")
	}
	if err := verifyAPKNativeHandoffAuthority(journal, record.PlanSHA256, record.ApprovalSHA256, false); err != nil {
		return apkNativeHandoffRecord{}, err
	}
	process, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || process != record.Coordinator {
		return apkNativeHandoffRecord{}, errors.Join(errors.New("APK gate publication coordinator changed"), err)
	}
	expected, err := apkTransitionGateBytes(record.PlanSHA256)
	if err != nil || !bytes.Equal(expected, body) {
		return apkNativeHandoffRecord{}, errors.Join(errors.New("APK gate publication bytes differ from compiled authority"), err)
	}
	dispatcher, err := stageAPKAnonymousGate(ctx, parent, "active-hook", body, 0700)
	if err != nil {
		return apkNativeHandoffRecord{}, err
	}
	defer func() { result = errors.Join(result, dispatcher.Close()) }()
	hook, err := stageAPKAnonymousGate(ctx, hooks, apkTransitionGateName, body, 0755)
	if err != nil {
		return apkNativeHandoffRecord{}, err
	}
	defer func() { result = errors.Join(result, hook.Close()) }()
	intent := apkGatePublicationIntent{apkGatePublicationSchema, record.PlanSHA256, record.ApprovalSHA256, record.Helper, record.Coordinator, dispatcher.publication, hook.publication}
	raw, err := apkExecutionJSON(intent)
	if err != nil {
		return apkNativeHandoffRecord{}, err
	}
	if err := writeAPKTransitionBytes(journal, "native-gate-publication.json", raw); err != nil {
		return apkNativeHandoffRecord{}, err
	}
	for _, stage := range []*apkAnonymousGate{dispatcher, hook} {
		actual, err := stage.Publish(ctx, journal, apkTransitionDigest(raw))
		if err != nil {
			return apkNativeHandoffRecord{}, err
		}
		if stage == dispatcher {
			record.Active = actual
		} else {
			record.Hook = actual
		}
	}
	return record, ctx.Err()
}
