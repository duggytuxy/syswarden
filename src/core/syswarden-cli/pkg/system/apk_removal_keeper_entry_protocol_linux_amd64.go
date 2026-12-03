//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const apkRemovalKeeperPreparationEntrySchema = "syswarden-apk-removal-keeper-preparation-entry/v1"

const apkRemovalKeeperEntrySchema = "syswarden-apk-removal-keeper-entry/v1"
const apkRemovalKeeperEntryControlSchema = "syswarden-apk-removal-keeper-entry-control/v1"

type apkRemovalKeeperEntryPacket struct {
	SealedArchive *apkRemovalLaunchArchiveBinding `json:"sealed_archive,omitempty"`
	Preparation   *apkRemovalPreparationRecord    `json:"preparation,omitempty"`
	Schema        string                          `json:"schema"`
	Challenge     string                          `json:"challenge"`
	BootID        string                          `json:"boot_id"`
	Outside       apkNativeProcess                `json:"outside"`
	Source        nativeActivationRuntimeFile     `json:"source"`
	Native        nativeActivationRuntimeFile     `json:"native"`
	Selected      apkRemovalNativeIdentity        `json:"selected"`
	Inputs        []apkRemovalRuntimeBinding      `json:"inputs"`
	Version       string                          `json:"version"`
	Manifest      []byte                          `json:"manifest"`
	Signature     []byte                          `json:"signature"`
}

type apkRemovalKeeperEntryControl struct {
	Schema     string           `json:"schema"`
	Operation  string           `json:"operation"`
	Challenge  string           `json:"challenge"`
	Outside    apkNativeProcess `json:"outside"`
	Keeper     apkNativeProcess `json:"keeper"`
	Supervisor apkNativeProcess `json:"supervisor"`
	Native     apkNativeProcess `json:"native"`
	Status     string           `json:"status,omitempty"`
}

func validateAPKRemovalKeeperEntryControl(p apkRemovalKeeperEntryControl, outside, keeper apkNativeProcess, challenge string) error {
	if p.Schema != apkRemovalKeeperEntryControlSchema || p.Outside != outside || p.Keeper != keeper || p.Challenge != challenge || !validSHA256(challenge) || outside.PID <= 1 || keeper.ParentPID != outside.PID || keeper.Executable != outside.Executable {
		return errors.New("APK keeper entry control differs from its original live roles")
	}
	if p.Operation == "closed" {
		if p.Status != "aborted" && p.Status != "refused" {
			return errors.New("APK keeper closed outcome is missing")
		}
	} else if p.Status != "" {
		return errors.New("APK keeper entry has an unexpected outcome")
	}
	switch p.Operation {
	case "ready", "start", "abort", "closed", "finish":
		if p.Supervisor != (apkNativeProcess{}) || p.Native != (apkNativeProcess{}) {
			return errors.New("APK keeper entry control has an unexpected native inventory")
		}
	case "held":
		if p.Supervisor.PID <= 1 || p.Supervisor.ParentPID != keeper.PID || p.Supervisor.Executable != keeper.Executable || p.Native.PID <= 1 || p.Native.ParentPID != p.Supervisor.PID || p.Native.PID == p.Supervisor.PID || p.Native.Start == 0 {
			return errors.New("APK keeper held notification has an invalid original family inventory")
		}
	default:
		return errors.New("APK keeper entry supports only guarded launch, held notification and abort closure")
	}
	return nil
}

func sendAPKRemovalKeeperEntryControl(ctx context.Context, socket *os.File, p apkRemovalKeeperEntryControl) error {
	_, err := sendAPKRemovalKeeperEntryControlOutcome(ctx, socket, p)
	return err
}

func sendAPKRemovalKeeperEntryControlOutcome(ctx context.Context, socket *os.File, p apkRemovalKeeperEntryControl) (bool, error) {
	if err := validateAPKRemovalKeeperEntryControl(p, p.Outside, p.Keeper, p.Challenge); err != nil {
		return false, err
	}
	raw, err := apkExecutionJSON(p)
	if err != nil {
		return false, err
	}
	return sendAPKRemovalDispatchPacketOutcome(ctx, socket, raw, nil)
}

func receiveAPKRemovalKeeperEntryControl(ctx context.Context, socket, handle *os.File, peer, outside, keeper apkNativeProcess, challenge string) (apkRemovalKeeperEntryControl, error) {
	var p apkRemovalKeeperEntryControl
	received, err := receiveAPKRemovalDispatchPacket(ctx, socket, peer, handle, 0)
	if err != nil {
		return p, err
	}
	defer received.Close()
	if err := decodeAPKTransitionJSON(received.raw, &p); err != nil {
		return p, err
	}
	canonical, err := apkExecutionJSON(p)
	if err != nil || !bytes.Equal(canonical, received.raw) {
		return p, errors.Join(errors.New("APK keeper entry control is not canonical"), err)
	}
	return p, validateAPKRemovalKeeperEntryControl(p, outside, keeper, challenge)
}

// This proof requires both original descriptors and the compiled trust roots.
// A sender-supplied verification key, pathname or previously saved digest is
// never accepted as authority for executing the guarded keeper family.
func apkRemovalKeeperEntryCandidate(ctx context.Context, p apkRemovalKeeperEntryPacket, archive *os.File) (*authenticatedAPKCandidate, error) {
	if ctx == nil || archive == nil || p.SealedArchive != nil || !validAPKRemovalKeeperEntrySchema(p) || !validSHA256(p.Challenge) || len(p.Manifest) == 0 || len(p.Manifest) > maxManifestBytes || len(p.Signature) == 0 || len(p.Signature) > maxSignatureAssetBytes || len(p.Inputs) == 0 || len(p.Inputs) > 32 {
		return nil, errors.New("APK keeper entry lacks bounded original signed inputs")
	}
	if _, err := apkRemovalStoppedNativeArguments(p.Selected.PackageName); err != nil {
		return nil, err
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return nil, err
	}
	manifest, err := verifySignedManifest(p.Manifest, p.Signature, p.Version, keys)
	if err != nil {
		return nil, err
	}
	target := packageTarget{packageName: p.Selected.PackageName, os: "linux", architecture: "amd64", format: packageFormatAPK, installer: "/sbin/apk"}
	target.filename, err = packageFilenameForName(p.Version, target.format, target.architecture, target.packageName)
	if err != nil {
		return nil, err
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return nil, err
	}
	before, err := verifyAPKRemovalReleaseDescriptor(ctx, archive, artifact)
	if err != nil {
		return nil, err
	}
	if err := attestNativePackageHeader(ctx, target, p.Version, archive); err != nil {
		return nil, err
	}
	after, err := verifyAPKRemovalReleaseDescriptor(ctx, archive, artifact)
	if err != nil || before != after {
		return nil, errors.Join(errors.New("APK keeper original archive changed during pinned-trust verification"), err)
	}
	return &authenticatedAPKCandidate{target: target, version: p.Version, artifact: artifact, file: archive, manifest: bytes.Clone(p.Manifest), signature: bytes.Clone(p.Signature), cliSHA256: p.Source.SHA256, offline: true, uid: 0, keys: keys}, nil
}

type apkRemovalKeeperEntryBootstrap struct {
	owner                                          *apkRemovalKeeperEntryBootstrap
	source, socket, native, archive, outsideHandle *os.File
	outside, keeper                                apkNativeProcess
	packet                                         apkRemovalKeeperEntryPacket
	sourceOwner                                    *apkRemovalLaunchSource
	closed                                         bool
}

func receiveAPKRemovalKeeperEntry(ctx context.Context) (owned *apkRemovalKeeperEntryBootstrap, result error) {
	if ctx == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK keeper entry requires its original root role")
	}
	b := &apkRemovalKeeperEntryBootstrap{source: os.NewFile(3, "apk-keeper-entry-source"), socket: os.NewFile(4, "apk-keeper-entry-control"), native: os.NewFile(5, "apk-keeper-entry-native"), archive: os.NewFile(6, "apk-keeper-entry-archive")}
	b.owner = b
	defer func() {
		if result != nil {
			result = errors.Join(result, b.close())
			owned = nil
		}
	}()
	for _, file := range []*os.File{b.source, b.socket, b.native, b.archive} {
		unix.CloseOnExec(int(file.Fd()))
	}
	// The keeper must survive outside loss while reaping the original family
	// with its native OFD retained. The original pidfd watcher drives abort.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, 0, 0, 0, 0); err != nil {
		return nil, err
	}
	parent := os.Getppid()
	if parent <= 1 {
		return nil, errors.New("APK keeper lost its original outside before bootstrap")
	}
	var err error
	b.outside, err = observeAPKNativeProcess(ctx, parent)
	if err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(parent, 0)
	if err != nil {
		return nil, err
	}
	b.outsideHandle = os.NewFile(uintptr(fd), "apk-keeper-original-outside")
	received, err := receiveAPKRemovalDispatchPacket(ctx, b.socket, b.outside, b.outsideHandle, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, received.Close()) }()
	if err := decodeAPKTransitionJSON(received.raw, &b.packet); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(b.packet)
	if err != nil || !bytes.Equal(canonical, received.raw) {
		return nil, errors.Join(errors.New("APK keeper entry bootstrap is not canonical"), err)
	}
	b.keeper, err = observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || b.packet.Outside != b.outside || b.packet.Source != b.outside.Executable || b.keeper.Executable != b.packet.Source || b.keeper.ParentPID != parent || os.Getppid() != parent {
		return nil, errors.Join(errors.New("APK keeper entry lost original source or ancestry"), err)
	}
	if err := attestAPKRemovalChildExecutable(b.source, b.packet.Source); err != nil {
		return nil, err
	}
	if err := attestAPKRemovalChildExecutable(b.native, b.packet.Native); err != nil {
		return nil, err
	}
	archive, err := retainAPKRemovalSealedLaunchArchive(ctx, b.packet, b.archive, b.keeper)
	if err != nil {
		return nil, err
	}
	b.sourceOwner, err = retainAPKRemovalLaunchSource(ctx, b.source, archive, b.packet.Selected, b.packet.Inputs)
	if err != nil {
		return nil, errors.Join(err, archive.close())
	}
	if b.sourceOwner.nativeIdentity != b.packet.Native || b.sourceOwner.boot != b.packet.BootID {
		return nil, errors.New("APK keeper entry native runtime or boot differs")
	}
	if b.packet.Preparation != nil {
		intent, err := retainAPKRemovalPreparationIntent(ctx, b.sourceOwner, *b.packet.Preparation)
		if err != nil {
			return nil, err
		}
		intent.entry = b
	}
	if err := validateAPKRemovalProcessHandle(ctx, b.outsideHandle, b.outside); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *apkRemovalKeeperEntryBootstrap) control(operation string) apkRemovalKeeperEntryControl {
	return apkRemovalKeeperEntryControl{Schema: apkRemovalKeeperEntryControlSchema, Operation: operation, Challenge: b.packet.Challenge, Outside: b.outside, Keeper: b.keeper}
}

func (b *apkRemovalKeeperEntryBootstrap) close() error {
	if b == nil || b.closed {
		return nil
	}
	if b.owner != b {
		return errors.New("APK copied keeper entry cannot close original descriptors")
	}
	if b.sourceOwner != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		err := b.sourceOwner.CloseAfterReaping(cleanup)
		cancel()
		if err != nil {
			return err
		}
	}
	b.closed = true
	var result error
	for _, file := range []*os.File{b.source, b.socket, b.native, b.archive, b.outsideHandle} {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	return result
}
