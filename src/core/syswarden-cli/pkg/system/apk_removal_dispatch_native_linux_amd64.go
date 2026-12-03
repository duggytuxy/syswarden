//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"

	"golang.org/x/sys/unix"
)

const apkRemovalNativeBootstrapSchema = "syswarden-apk-removal-native-bootstrap/v1"
const apkRemovalLockedNativeBootstrapSchema = "syswarden-apk-removal-native-bootstrap/v3"

type apkRemovalFamilyBootstrap struct {
	source, control, native *os.File
	sourceIdentity          nativeActivationRuntimeFile
	nativeIdentity          nativeActivationRuntimeFile
	parent                  apkNativeProcess
	input                   *apkRemovalConfirmationInput
	profile                 string
	repositories            *apkRemovalEmptyRepositories
}

type apkRemovalNativeBootstrapPacket struct {
	Schema     string                       `json:"schema"`
	Parent     apkNativeProcess             `json:"parent"`
	Source     nativeActivationRuntimeFile  `json:"source"`
	Native     nativeActivationRuntimeFile  `json:"native"`
	Selected   string                       `json:"selected"`
	Challenge  string                       `json:"challenge"`
	Profile    string                       `json:"profile,omitempty"`
	Repository *apkRemovalRepositoryBinding `json:"repository,omitempty"`
}

func (b *apkRemovalFamilyBootstrap) revalidate(ctx context.Context, command *exec.Cmd) error {
	if b == nil || b.input == nil || command == nil || b.profile != "" && b.profile != apkRemovalNativeLockStopProfile {
		return errors.New("APK family bootstrap profile is unsupported")
	}
	role := "native"
	if b.profile == apkRemovalNativeLockStopProfile {
		role = "native-lock-stop"
		if err := b.repositories.check(ctx, b.parent); err != nil {
			return err
		}
	} else if b.repositories != nil {
		return errors.New("APK legacy bootstrap cannot inherit a repository descriptor")
	}
	if command.Path != "/proc/self/fd/5" || !reflect.DeepEqual(command.Args, []string{"/proc/self/fd/5", "internal-apk-removal-role", role}) || b.parent.PID != os.Getpid() || command.Stdin != nil {
		return errors.New("APK family bootstrap is not the fixed original supervisor child")
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != b.parent || current.Executable != b.sourceIdentity {
		return errors.Join(errors.New("APK family bootstrap original supervisor source changed"), err)
	}
	if err := attestAPKRemovalChildExecutable(b.source, b.sourceIdentity); err != nil {
		return err
	}
	if err := attestAPKRemovalChildExecutable(b.native, b.nativeIdentity); err != nil {
		return err
	}
	if err := b.input.checkPipe(); err != nil {
		return err
	}
	_, err = attestAPKRemovalKeeperSocket(b.control, true)
	return err
}

func runAPKRemovalNativeRole(ctx context.Context) (result error) {
	return runAPKRemovalNativeRoleProfile(ctx, "")
}

func runAPKRemovalNativeRoleProfile(ctx context.Context, profile string) (result error) {
	if profile != "" && profile != apkRemovalNativeLockStopProfile {
		return errors.New("APK native bootstrap profile is unsupported")
	}
	source := os.NewFile(5, "apk-removal-original-source")
	control := os.NewFile(6, "apk-removal-original-native-control")
	native := os.NewFile(7, "apk-removal-original-native-image")
	defer func() { result = errors.Join(result, source.Close(), control.Close(), native.Close()) }()
	parent, err := observeAPKNativeProcess(ctx, os.Getppid())
	if err != nil {
		return err
	}
	fd, err := unix.PidfdOpen(parent.PID, 0)
	if err != nil {
		return err
	}
	handle := os.NewFile(uintptr(fd), "apk-removal-native-original-parent")
	defer handle.Close()
	received, err := receiveAPKRemovalDispatchPacket(ctx, control, parent, handle, 0)
	if err != nil {
		return err
	}
	defer received.Close()
	var packet apkRemovalNativeBootstrapPacket
	if err := decodeAPKTransitionJSON(received.raw, &packet); err != nil {
		return err
	}
	if profile == apkRemovalNativeLockStopProfile {
		canonical, err := apkExecutionJSON(packet)
		if err != nil || !bytes.Equal(canonical, received.raw) {
			return errors.Join(errors.New("APK prospective native bootstrap is not canonical"), err)
		}
	}
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	wantSchema := apkRemovalNativeBootstrapSchema
	if profile == apkRemovalNativeLockStopProfile {
		wantSchema = apkRemovalLockedNativeBootstrapSchema
	}
	if err != nil || packet.Schema != wantSchema || packet.Profile != profile || packet.Parent != parent || parent.PID != os.Getppid() || packet.Source != parent.Executable || self.Executable != packet.Source || !validSHA256(packet.Challenge) {
		return errors.Join(errors.New("APK native role lacks its original source and supervisor packet"), err)
	}
	var repositories *os.File
	if profile == apkRemovalNativeLockStopProfile {
		if packet.Repository == nil {
			return errors.New("APK guarded native bootstrap lacks its original repository binding")
		}
		if err := attestAPKRemovalRepositoryDescriptor(apkRemovalRepositoryFD, *packet.Repository, 0); err != nil {
			return err
		}
		repositories = os.NewFile(apkRemovalRepositoryFD, "apk-inherited-empty-repositories")
		defer func() { result = errors.Join(result, repositories.Close()) }()
		if _, err := unix.FcntlInt(repositories.Fd(), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			return err
		}
	} else if packet.Repository != nil {
		return errors.New("APK legacy bootstrap cannot admit a repository binding")
	}
	if err := attestAPKRemovalChildExecutable(source, packet.Source); err != nil {
		return err
	}
	if err := attestAPKRemovalChildExecutable(native, packet.Native); err != nil {
		return err
	}
	// The inherited control and source references remain close-on-exec. The
	// existing family child consumes only its original FD3/FD4 custody pipes.
	for _, file := range []*os.File{source, control, native} {
		unix.CloseOnExec(int(file.Fd()))
	}
	return execAPKRemovalFamilyChildProfile(ctx, parent, native, packet.Native, packet.Selected, profile, repositories, packet.Repository)
}

// Source provenance is admitted by the original launcher before reaching this
// fixed role path. The boundary owns actual startup, anonymous output and FD0;
// no database snapshot or installed-origin token is accepted as launch proof.
func startAPKRemovalDispatchLockFamily(ctx context.Context, source *os.File, sourceIdentity nativeActivationRuntimeFile, native *os.File, boundary *apkRemovalFamilyLockBoundary) (_ *apkRemovalFamilyController, result error) {
	if boundary == nil || boundary.owner != boundary || boundary.family != nil || boundary.closed || boundary.diagnostics == nil || boundary.input == nil || boundary.supervisor.PID != os.Getpid() || boundary.supervisor.Executable != sourceIdentity {
		return nil, errors.New("APK guarded family lacks its actual original supervisor and I/O owners")
	}
	if err := boundary.repositories.check(ctx, boundary.supervisor); err != nil {
		return nil, err
	}
	if err := boundary.diagnostics.check(); err != nil {
		return nil, err
	}
	if err := attestAPKRemovalChildExecutable(source, sourceIdentity); err != nil {
		return nil, err
	}
	if err := attestAPKRemovalChildExecutable(native, boundary.nativeImage); err != nil {
		return nil, err
	}
	if err := boundary.startup.Revalidate(ctx); err != nil {
		return nil, err
	}
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, left.Close(), right.Close()) }()
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return nil, err
	}
	packet := apkRemovalNativeBootstrapPacket{Schema: apkRemovalLockedNativeBootstrapSchema, Parent: boundary.supervisor, Source: sourceIdentity, Native: boundary.nativeImage, Selected: boundary.selected, Challenge: challenge, Profile: apkRemovalNativeLockStopProfile, Repository: &boundary.repositories.binding}
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		return nil, err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
		return nil, err
	}
	command := exec.Command("/proc/self/fd/5", "internal-apk-removal-role", "native-lock-stop") // #nosec G204 -- Fixed descriptor-bound original source and prospective role.
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C"}
	bootstrap := &apkRemovalFamilyBootstrap{source: source, control: right, native: native, sourceIdentity: sourceIdentity, nativeIdentity: boundary.nativeImage, parent: boundary.supervisor, input: boundary.input, profile: apkRemovalNativeLockStopProfile, repositories: boundary.repositories}
	return startAPKRemovalFamilyWithBoundary(ctx, command, boundary.diagnostics.write, bootstrap, boundary)
}
