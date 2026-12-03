//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const apkRemovalPreparationGuardedBootstrapSchema = "syswarden-apk-removal-preparation-guarded-bootstrap/v1"

const apkRemovalGuardedBootstrapSchema = "syswarden-apk-removal-guarded-bootstrap/v1"
const apkRemovalGuardedControlSchema = "syswarden-apk-removal-guarded-control/v1"

// A failed original cleanup keeps concrete references reachable until this
// disposable role exits. Garbage collection cannot release partial custody.
var apkRemovalGuardedUnclosed struct {
	sync.Mutex
	owners []any
}

func retainAPKRemovalGuardedUnclosed(owners ...any) {
	apkRemovalGuardedUnclosed.Lock()
	defer apkRemovalGuardedUnclosed.Unlock()
	apkRemovalGuardedUnclosed.owners = append(apkRemovalGuardedUnclosed.owners, owners...)
}

type apkRemovalGuardedBootstrapPacket struct {
	Preparation *apkRemovalPreparationRecord `json:"preparation,omitempty"`
	Schema      string                       `json:"schema"`
	Challenge   string                       `json:"challenge"`
	BootID      string                       `json:"boot_id"`
	Keeper      apkNativeProcess             `json:"keeper"`
	Source      nativeActivationRuntimeFile  `json:"source"`
	Native      nativeActivationRuntimeFile  `json:"native"`
	Selected    apkRemovalNativeIdentity     `json:"selected"`
	Inputs      []apkRemovalRuntimeBinding   `json:"inputs"`
}

type apkRemovalGuardedControl struct {
	Schema     string           `json:"schema"`
	Operation  string           `json:"operation"`
	Challenge  string           `json:"challenge"`
	Supervisor apkNativeProcess `json:"supervisor"`
}

// This original bootstrap is constructed only by consuming the fixed inherited
// source, socket and native descriptors from the actual keeper parent. A packet
// or copied process description alone never constructs this live capability.
type apkRemovalGuardedSupervisorBootstrap struct {
	preparation               *apkRemovalPreparationRecord
	preparationStoreAttempted bool
	preparationStore          *apkRemovalPreparationStore
	firstHook                 *apkRemovalFirstHookSupervisor
	owner                     *apkRemovalGuardedSupervisorBootstrap
	original                  *apkRemovalSupervisorOriginal
	source, native            *os.File
	socket                    *os.File
	keeperHandle              *os.File
	keeper, supervisor        apkNativeProcess
	packet                    apkRemovalGuardedBootstrapPacket
	startup                   *apkRemovalStartupCustody
	closed                    bool
}

func receiveAPKRemovalGuardedSupervisorBootstrap(ctx context.Context) (owned *apkRemovalGuardedSupervisorBootstrap, result error) {
	if ctx == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK guarded supervisor requires its original root role")
	}
	b := &apkRemovalGuardedSupervisorBootstrap{source: os.NewFile(3, "apk-guarded-original-source"), socket: os.NewFile(4, "apk-guarded-original-keeper-control"), native: os.NewFile(5, "apk-guarded-original-native")}
	b.owner = b
	defer func() {
		if result != nil {
			result = errors.Join(result, b.close())
			owned = nil
		}
	}()
	for _, file := range []*os.File{b.source, b.socket, b.native} {
		unix.CloseOnExec(int(file.Fd()))
	}
	parent := os.Getppid()
	if parent <= 1 {
		return nil, errors.New("APK guarded supervisor lost its original keeper before bootstrap")
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return nil, err
	}
	var err error
	b.keeper, err = observeAPKNativeProcess(ctx, parent)
	if err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(parent, 0)
	if err != nil {
		return nil, err
	}
	b.keeperHandle = os.NewFile(uintptr(fd), "apk-guarded-original-keeper")
	received, err := receiveAPKRemovalDispatchPacket(ctx, b.socket, b.keeper, b.keeperHandle, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, received.Close()) }()
	if err := decodeAPKTransitionJSON(received.raw, &b.packet); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(b.packet)
	if err != nil || !bytes.Equal(canonical, received.raw) {
		return nil, errors.Join(errors.New("APK guarded supervisor bootstrap is not canonical"), err)
	}
	b.supervisor, err = observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || !validAPKRemovalPreparationGuardedBootstrap(b.packet) || !validSHA256(b.packet.Challenge) || b.packet.Keeper != b.keeper || parent != os.Getppid() || b.supervisor.ParentPID != parent || b.packet.Source != b.keeper.Executable || b.supervisor.Executable != b.packet.Source {
		return nil, errors.Join(errors.New("APK guarded supervisor lacks its original source and parent binding"), err)
	}
	if !validAPKRemovalPreparationGuardedBootstrap(b.packet) {
		return nil, errors.New("APK guarded preparation invocation differs from the authenticated bootstrap")
	}
	if b.packet.Preparation != nil {
		copy := *b.packet.Preparation
		b.preparation = &copy
	}
	if _, err := apkRemovalStoppedNativeArguments(b.packet.Selected.PackageName); err != nil {
		return nil, err
	}
	if err := attestAPKRemovalChildExecutable(b.source, b.packet.Source); err != nil {
		return nil, err
	}
	if err := attestAPKRemovalChildExecutable(b.native, b.packet.Native); err != nil {
		return nil, err
	}
	b.startup, err = inspectAPKRemovalStartup(ctx, "/", b.packet.Inputs)
	if err != nil {
		return nil, err
	}
	if b.startup.loader.expected["/sbin/apk"] != b.packet.Native {
		return nil, errors.New("APK guarded supervisor native descriptor differs from retained runtime")
	}
	if err := b.check(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *apkRemovalGuardedSupervisorBootstrap) check(ctx context.Context) error {
	if b == nil || b.owner != b || b.closed || ctx == nil || b.startup == nil || b.supervisor.PID != os.Getpid() || os.Getppid() != b.keeper.PID || b.packet.Keeper != b.keeper {
		return errors.New("APK guarded bootstrap lost its original live owners")
	}
	if b.preparation != nil {
		if err := checkAPKRemovalPreparationDeadline(*b.preparation); err != nil {
			return err
		}
	}
	if err := validateAPKRemovalProcessHandle(ctx, b.keeperHandle, b.keeper); err != nil {
		return err
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != b.supervisor {
		return errors.Join(errors.New("APK guarded supervisor source changed"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != b.packet.BootID {
		return errors.Join(errors.New("APK guarded supervisor original boot changed"), err)
	}
	if _, err := attestAPKRemovalKeeperSocket(b.socket, true); err != nil {
		return err
	}
	return b.startup.Revalidate(ctx)
}

func (b *apkRemovalGuardedSupervisorBootstrap) close() error {
	if b == nil || b.closed {
		return nil
	}
	if b.owner != b {
		return errors.New("APK guarded bootstrap copy cannot close original descriptors")
	}
	if b.original != nil && !b.original.closed {
		return errors.New("APK guarded bootstrap retains original snapshot before family reaping")
	}
	b.closed = true
	var result error
	for _, file := range []*os.File{b.source, b.native, b.socket, b.keeperHandle} {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	if b.startup != nil {
		result = errors.Join(result, b.startup.Close())
	}
	return result
}

func sendAPKRemovalGuardedControl(ctx context.Context, socket *os.File, operation, challenge string, supervisor apkNativeProcess) error {
	if operation != "ready" && operation != "start" && operation != "abort" || !validSHA256(challenge) || supervisor.PID <= 1 {
		return errors.New("APK guarded control operation is outside the fixed role protocol")
	}
	raw, err := apkExecutionJSON(apkRemovalGuardedControl{apkRemovalGuardedControlSchema, operation, challenge, supervisor})
	if err != nil {
		return err
	}
	return sendAPKRemovalDispatchPacket(ctx, socket, raw, nil)
}

func receiveAPKRemovalGuardedControl(ctx context.Context, socket, handle *os.File, peer, supervisor apkNativeProcess, challenge string) (string, error) {
	received, err := receiveAPKRemovalDispatchPacket(ctx, socket, peer, handle, 0)
	if err != nil {
		return "", err
	}
	defer received.Close()
	var packet apkRemovalGuardedControl
	if err := decodeAPKTransitionJSON(received.raw, &packet); err != nil {
		return "", err
	}
	canonical, err := apkExecutionJSON(packet)
	if err != nil || !bytes.Equal(canonical, received.raw) || packet.Schema != apkRemovalGuardedControlSchema || packet.Challenge != challenge || packet.Supervisor != supervisor || packet.Operation != "ready" && packet.Operation != "start" && packet.Operation != "abort" {
		return "", errors.Join(errors.New("APK guarded control differs from the original role session"), err)
	}
	return packet.Operation, nil
}

func runAPKRemovalGuardedSupervisorRole(parent context.Context) (result error) {
	initial, cancelInitial := context.WithTimeout(parent, 90*time.Second)
	defer cancelInitial()
	bootstrap, err := receiveAPKRemovalGuardedSupervisorBootstrap(initial)
	if err != nil {
		return err
	}
	ctx, cancel, err := apkRemovalPreparationRoleContext(parent, initial, bootstrap.preparation)
	if err != nil {
		return errors.Join(err, bootstrap.close())
	}
	defer cancel()
	var boundary *apkRemovalFamilyLockBoundary
	var family *apkRemovalFamilyController
	var stop *apkRemovalFamilyLockStop
	controlledAbort := false
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		controller := family
		if controller == nil && boundary != nil {
			controller = boundary.family
		}
		if controller != nil {
			final := controller.Close(cleanup)
			complete := final.Record.CleanupComplete && final.Record.OriginalGroupsReaped && final.Record.WaitChildrenExhausted
			// The exact cancellation produced by our authenticated abort is an
			// expected outcome only with genuine original-family closure. Any
			// joined or other controller error remains a failure.
			if !controlledAbort || ctx.Err() != nil || !complete || final.Err != context.Canceled {
				result = errors.Join(result, final.Err)
			}
			if !final.Record.CleanupComplete || !final.Record.OriginalGroupsReaped || !final.Record.WaitChildrenExhausted {
				// Preserve live source, FD0 and diagnostics references until the
				// original controller can prove actual whole-family closure.
				retainAPKRemovalGuardedUnclosed(bootstrap, boundary, controller, stop)
				result = errors.Join(result, errors.New("APK guarded supervisor retains incomplete original family cleanup"))
				return
			}
		}
		if bootstrap.firstHook != nil {
			if err := bootstrap.firstHook.closeAfterReaping(cleanup); err != nil {
				retainAPKRemovalGuardedUnclosed(bootstrap, boundary, controller, stop)
				result = errors.Join(result, err)
				return
			}
		}
		if bootstrap.preparationStore != nil {
			if err := bootstrap.preparationStore.CloseAfterReaping(cleanup); err != nil {
				retainAPKRemovalGuardedUnclosed(bootstrap, boundary, controller, stop)
				result = errors.Join(result, err)
				return
			}
		}
		if bootstrap.original != nil {
			if err := bootstrap.original.CloseAfterReaping(cleanup); err != nil {
				retainAPKRemovalGuardedUnclosed(bootstrap, boundary, controller, stop)
				result = errors.Join(result, err)
				return
			}
		}
		if stop != nil {
			result = errors.Join(result, stop.CloseAfterReaping(cleanup))
		}
		if boundary != nil {
			if err := boundary.CloseAfterReaping(cleanup); err != nil {
				retainAPKRemovalGuardedUnclosed(bootstrap, boundary, controller, stop)
				result = errors.Join(result, err)
				return
			}
		}
		result = errors.Join(result, bootstrap.close())
	}()
	if err := sendAPKRemovalGuardedControl(ctx, bootstrap.socket, "ready", bootstrap.packet.Challenge, bootstrap.supervisor); err != nil {
		return err
	}
	operation, err := receiveAPKRemovalGuardedControl(ctx, bootstrap.socket, bootstrap.keeperHandle, bootstrap.keeper, bootstrap.supervisor, bootstrap.packet.Challenge)
	if err != nil || operation != "start" {
		return errors.Join(errors.New("APK guarded supervisor did not receive original launch permission"), err)
	}
	if err := bootstrap.check(ctx); err != nil {
		return err
	}
	boundary, err = newAPKRemovalFamilyLockBoundary(ctx, "/", bootstrap.packet.Native, bootstrap.packet.Selected.PackageName, bootstrap.startup)
	if err != nil {
		return err
	}
	if err := boundary.prepareLaunchIO(ctx); err != nil {
		return err
	}
	family, err = startAPKRemovalDispatchLockFamily(ctx, bootstrap.source, bootstrap.packet.Source, bootstrap.native, boundary)
	if err != nil {
		return err
	}
	stop, err = family.AwaitNativeLockStop(ctx)
	if err != nil {
		return err
	}
	if err := stop.SendToKeeper(ctx, bootstrap.socket, bootstrap.keeper, bootstrap.keeperHandle); err != nil {
		return err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, bootstrap.socket, bootstrap.keeper, bootstrap.keeperHandle, 0)
	if err != nil {
		return err
	}
	var receipt apkRemovalNativeLockStopReceipt
	err = decodeAPKTransitionJSON(received.raw, &receipt)
	canonical, canonicalErr := apkExecutionJSON(receipt)
	if err != nil || canonicalErr != nil || !bytes.Equal(canonical, received.raw) {
		return errors.Join(errors.New("APK keeper stopped-lock receipt is noncanonical"), err, canonicalErr, received.Close())
	}
	if err := received.Close(); err != nil {
		return err
	}
	if receipt.Schema != apkRemovalNativeLockStopReceiptSchema || receipt.Profile != apkRemovalNativeLockStopProfile || receipt.Challenge != stop.state.challenge || receipt.BootID != stop.boot || receipt.Keeper != bootstrap.keeper || receipt.Supervisor != bootstrap.supervisor || receipt.Native != stop.native || receipt.StopSequence != stop.sequence || receipt.Repositories != stop.repositories || receipt.Observation.Exited || receipt.Observation.Original.Native != stop.native || receipt.Observation.Original.Descriptor != strconv.Itoa(stop.descriptor) || receipt.Observation.Original.Lock != stop.lock.Lock || receipt.Observation.Original.MountID != stop.mountID || !validSHA256(receipt.Observation.InfoSHA256) {
		return errors.New("APK keeper receipt differs from the actual original stopped lock")
	}
	if _, err := family.originalNativeLockStop(ctx, stop); err != nil {
		return err
	}
	if !reflect.DeepEqual(boundary.named.proposal, stop.lock) {
		return errors.New("APK original held lock changed after keeper receipt")
	}
	_, _, nativeRaw, err := boundary.nativeDescriptor(stop.descriptor)
	if err != nil || receipt.Observation.Original.InfoSHA256 != apkTransitionDigest([]byte(nativeRaw)) {
		return errors.Join(errors.New("APK keeper receipt differs from the actual held native fdinfo"), err)
	}
	// The optional sealed original is retained on this exact supervisor.
	// Both the legacy path and the retained path still end only in abort.
	controlledAbort, err = receiveAPKRemovalGuardedOriginalOrAbort(ctx, bootstrap, stop)
	return err
}
