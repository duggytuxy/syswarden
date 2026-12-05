//go:build linux

package system

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed native_rpm_rescue_dnf.py
var rpmRescueDNF4Frontend string

func retainStoppedInputs(ctx context.Context, root *pinnedServiceDirectory, ordinary rpmRescuePreparation, request NativeUpdateRequest, scopeSHA string, state *nativeRPMStateObservation) (_ *nativeUpdatePreparation, _ string, _ *pinnedServiceDirectory, result error) {
	tmp := "pending-stopped-" + scopeSHA
	if err := root.root.Mkdir(tmp, 0700); err != nil {
		return nil, "", nil, err
	}
	d, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, tmp))
	if err != nil {
		return nil, "", nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	plan := &nativeUpdatePreparation{rpmRepair: ordinary.Repair, RPMRepairAuthoritySHA256: ordinary.Native.RepairAuthoritySHA256, Schema: nativeUpdatePreparationV1, Mode: "inactive", PackageName: ordinary.Native.Source.Artifact.PackageName, Format: packageFormatRPM, RuntimeActivationPending: true}
	for _, role := range []struct {
		name   string
		input  rpmRescueArtifact
		bundle string
		out    *nativeUpdateArtifactRecord
	}{{"source", ordinary.Native.Source, request.SourceBundle, &plan.Source}, {"candidate", ordinary.Native.Candidate, request.CandidateBundle, &plan.Candidate}} {
		if err = d.root.Mkdir(role.name, 0700); err != nil {
			return nil, "", nil, err
		}
		child, e := openNativeUpdateDirectory(filepath.Join(d.file.Name(), role.name))
		if e != nil {
			return nil, "", nil, e
		}
		target, e := nativeUpdateTarget(role.input.Version, packageFormatRPM, plan.PackageName)
		if e == nil {
			*role.out, e = retainNativeUpdateBundle(ctx, role.bundle, role.input.Version, target, child)
		}
		if e = errors.Join(e, closeAPKExecutionDirectory(child)); e != nil {
			return nil, "", nil, e
		}
		v := role.out
		if v.Artifact.SHA256 != role.input.Artifact.SHA256 || v.ManifestSHA256 != role.input.ManifestSHA256 || v.SignatureSHA256 != role.input.SignatureSHA256 {
			return nil, "", nil, errors.New("signed stopped-target bundle differs from operator authority")
		}
	}
	if err := validateNativeUpdatePair(plan); err != nil {
		return nil, "", nil, err
	}
	if plan.SourceContract != nativeUpdateProtocol {
		return nil, "", nil, errors.New("stopped-target pair requires original cooperative scriptlets")
	}
	plan.Mode = "stopped-target"
	plan.rpmState = state
	plan.RPMHeaders, err = nativeRPMPreparedHeaders(state, plan)
	if err != nil {
		return nil, "", nil, err
	}
	plan.RPMBuildIDs, err = prepareNativeUpdateBuildIDs(ctx, plan)
	if err != nil {
		return nil, "", nil, err
	}
	plan.Original.BuildIDUnrelatedSHA256, err = observeNativeUpdateBuildIDs(ctx, plan, false, true)
	if err != nil {
		return nil, "", nil, err
	}
	plan.Original.AdministratorSHA256, err = observeRPMRescueDiskAdministrator(ctx)
	if err != nil {
		return nil, "", nil, err
	}
	plan.Original.HostSHA256 = scopeSHA
	plan.Original.SourcePayloadSHA256, _, plan.Original.PayloadMetadataSHA256, err = captureNativeUpdatePayloadWith(ctx, plan, false, true)
	if err != nil {
		return nil, "", nil, err
	}
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return nil, "", nil, err
	}
	sum := apkTransitionDigest(raw)
	if err = writeAPKTransitionBytes(d, "plan.json", raw); err != nil {
		return nil, "", nil, err
	}
	if err = root.root.Rename(tmp, "preparation-"+sum); err != nil {
		return nil, "", nil, err
	}
	if err = root.sync(); err != nil {
		return nil, "", nil, err
	}
	plan.retainedPath = filepath.Join(nativeUpdateRoot, "preparation-"+sum)
	kept, err := openNativeUpdateDirectory(plan.retainedPath)
	return plan, sum, kept, err
}

type rpmRescueExecutionGuard struct {
	mu       sync.Mutex
	port     *os.File
	machine  rpmRescueMachine
	ordinary rpmRescuePreparation
	scope    string
	fail     error
}

func (g *rpmRescueExecutionGuard) signal(ctx context.Context, stage string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail != nil {
		return g.fail
	}
	_, g.fail = exchangeRPMRescueSession(ctx, g.port, stage, g.machine, g.ordinary.Native, g.scope, g.ordinary.ControllerSHA256)
	return g.fail
}

func (g *rpmRescueExecutionGuard) check(ctx context.Context) error {
	current, err := captureRPMRescueMachine(true)
	if err != nil || current != g.machine {
		return errors.Join(errors.New("stopped RPM target or rescue boot changed"), err)
	}
	var root unix.Stat_t
	if err := unix.Stat("/", &root); err != nil {
		return err
	}
	for path, target := range map[string]string{"/bin": "usr/bin", "/sbin": "usr/sbin", "/usr/bin/sh": "bash"} {
		var link unix.Stat_t
		value, readErr := os.Readlink(path)
		err := unix.Lstat(path, &link)
		if readErr != nil || err != nil || value != target || link.Mode&unix.S_IFMT != unix.S_IFLNK || link.Uid != 0 || link.Gid != 0 || link.Dev != root.Dev {
			return errors.Join(errors.New("stopped RPM interpreter or helper alias differs from the qualified root"), readErr, err)
		}
	}
	for _, path := range []string{"/run/systemd/system", "/run/systemd/private", "/run/dbus/system_bus_socket"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("stopped RPM target exposes a running service manager")
		}
	}
	netNS, err := os.Readlink("/proc/self/ns/net")
	initNS, other := os.Readlink("/proc/1/ns/net")
	if err != nil || other != nil || initNS == netNS {
		return errors.Join(errors.New("stopped RPM execution requires a private network namespace"), err, other)
	}
	network, err := net.Interfaces()
	if err != nil || len(network) != 1 || network[0].Flags&net.FlagLoopback == 0 {
		return errors.Join(errors.New("stopped RPM network namespace contains an external interface"), err)
	}
	digest, err := observeRPMRescueDiskAdministrator(ctx)
	if err != nil || digest != g.ordinary.DiskAdministratorSHA256 {
		return errors.Join(errors.New("stopped RPM target administrator state changed"), err)
	}
	return nil
}

func (g *rpmRescueExecutionGuard) checkPhase(ctx context.Context, h *nativeUpdateHandoff, phase string) error {
	if h.plan.Format != packageFormatRPM || h.execution.Mode != "stopped-target" {
		return errors.New("stopped RPM hook is outside its original execution")
	}
	if err := g.check(ctx); err != nil {
		return err
	}
	after := nativeUpdateAfterPhase(packageFormatRPM, phase)
	shared, err := observeNativeUpdateBuildIDs(ctx, h.plan, after, false)
	if err != nil || shared != h.plan.Original.BuildIDUnrelatedSHA256 {
		return errors.Join(errors.New("unrelated stopped RPM build IDs changed at "+phase), err)
	}
	_, _, metadata, err := captureNativeUpdatePayloadWith(ctx, h.plan, after, false)
	if err != nil || metadata != h.plan.Original.PayloadMetadataSHA256 {
		return errors.Join(errors.New("stopped RPM payload or metadata differs at "+phase), err)
	}
	return g.signal(ctx, phase)
}

func (g *rpmRescueExecutionGuard) monitor(ctx context.Context, cancel context.CancelFunc) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(1500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := g.signal(ctx, "pulse"); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return sync.OnceFunc(func() { close(stop); <-done })
}

func rpmRescueUnrelated(p *nativeUpdatePreparation, state *nativeRPMStateObservation, after bool) (string, string, error) {
	input := nativeObservationInputsForUpdate(p)
	input.rpmState = state
	header, err := nativeRPMSelectedHeader(input, after)
	if err != nil {
		return "", "", err
	}
	key, err := nativeRPMQueryNEVRA(header)
	if err != nil {
		return "", "", err
	}
	other, reasons, err := nativeRPMUnrelatedState(input, key)
	if err != nil {
		return "", "", err
	}
	sum, err := nativeRPMStateDigest(other)
	return sum, reasons, err
}

// ApplyNativeRPMRescue consumes a separate stopped-scope approval while the
// controller holding the leased local image answers fresh challenges.
type RPMRescueApplyResult struct {
	Execution     string `json:"execution"`
	PendingSHA256 string `json:"pending_sha256"`
}

func ApplyNativeRPMRescue(ctx context.Context, ordinaryFile, ordinarySHA, scopeSHA, sourceBundle, candidateBundle string) (_ *RPMRescueApplyResult, result error) {
	if ctx == nil || !validSHA256(scopeSHA) || scopeSHA == ordinarySHA {
		return nil, errors.New("stopped RPM execution requires a distinct scope approval")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	review, err := VerifyNativeRPMRescueScope(ctx, ordinaryFile, ordinarySHA, sourceBundle, candidateBundle)
	if err != nil || review == nil || review.SHA256 != scopeSHA {
		return nil, errors.Join(errors.New("fresh stopped RPM scope differs from the execution approval"), err)
	}
	ordinary, err := readRPMRescuePreparation(ordinaryFile, ordinarySHA)
	if err != nil || !validSHA256(ordinary.ControllerSHA256) {
		return nil, errors.Join(errors.New("stopped RPM execution lacks the approved ordinary controller session"), err)
	}
	machine, err := captureRPMRescueMachine(true)
	if err != nil {
		return nil, err
	}
	if err := checkRPMRescueBootBinding(ordinary.Machine, machine); err != nil {
		return nil, err
	}
	port, err := openRPMRescueSessionPort()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, port.Close()) }()
	g := &rpmRescueExecutionGuard{port: port, machine: machine, ordinary: ordinary, scope: scopeSHA}
	if err := g.check(ctx); err != nil {
		return nil, err
	}
	request := NativeUpdateRequest{rpmRepair: ordinary.Repair, Mode: "inactive", SourceVersion: ordinary.Native.Source.Version, SourceBundle: sourceBundle, CandidateVersion: ordinary.Native.Candidate.Version, CandidateBundle: candidateBundle}
	var initial *nativeRPMStateObservation
	var foreign, reasons string
	err = withNativeRPMPreflight(ctx, request, ordinary.Native.Source.Artifact.PackageName, true, func(p *nativeUpdatePreparation, state *nativeRPMStateObservation, lease *nativeRPMConsumerCustody) error {
		n, e := rpmRescueNativeState(ctx, p, state)
		if e != nil || n != ordinary.Native || state.Selection == nil || state.StoppedPlugins == nil {
			return errors.Join(errors.New("stopped RPM native state changed before execution"), e)
		}
		foreign, reasons, e = rpmRescueUnrelated(p, state, false)
		if e != nil {
			return e
		}
		initial = cloneNativeRPMState(state)
		return lease.source.revalidate(ctx)
	})
	if err != nil {
		return nil, err
	}
	var rootFS unix.Statfs_t
	if err := unix.Statfs("/", &rootFS); err != nil || rootFS.Flags&unix.ST_RDONLY != 0 {
		return nil, errors.Join(errors.New("approved RPM execution requires a writable stopped target"), err)
	}
	var root *pinnedServiceDirectory
	if ordinary.Repair != nil {
		root, err = openNativeUpdateRoot(false)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
		if err := ordinary.Repair.verifyJournal(ctx, root); err != nil {
			return nil, err
		}
	}
	if err := g.signal(ctx, "apply"); err != nil {
		return nil, err
	}
	stop := g.monitor(ctx, cancel)
	defer stop()
	if err := prepareRPMRescueBackup(ctx, ordinary.BackupParent, initial); err != nil {
		return nil, err
	}
	if root == nil {
		root, err = openNativeUpdateRoot(true)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
		if err := ordinary.Repair.verifyJournal(ctx, root); err != nil {
			return nil, err
		}
	}
	plan, prepSHA, prep, err := retainStoppedInputs(ctx, root, ordinary, request, scopeSHA, initial)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(prep)) }()
	execution, err := nativeUpdateExecutionFor(plan, prepSHA)
	if err != nil {
		return nil, err
	}
	actor, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || ordinary.coordinator() != actor.Executable.SHA256 {
		return nil, errors.Join(errors.New("stopped coordinator differs from its approved executable"), err)
	}
	raw, err := apkExecutionJSON(execution)
	if err != nil {
		return nil, err
	}
	sum := apkTransitionDigest(raw)
	leaf := "execution-" + sum
	if err := root.root.Mkdir(leaf, 0700); err != nil {
		return nil, err
	}
	d, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, leaf))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	if err := writeAPKTransitionBytes(d, "execution-plan.json", raw); err != nil {
		return nil, err
	}
	auth, err := apkExecutionJSON(nativeUpdateApproval{"syswarden-native-update-approval/v1", sum, "explicit-native-payload-execution"})
	if err != nil {
		return nil, err
	}
	if err := writeAPKTransitionBytes(d, "execution-approval.json", auth); err != nil {
		return nil, err
	}
	if err := nativeUpdateWrite(d, "stopped-target-approval.json", map[string]string{"ordinary_sha256": ordinarySHA, "scope_sha256": scopeSHA, "controller_session_sha256": ordinary.ControllerSHA256, "native_proof": initial.ProofSHA256, "unrelated_packages": foreign, "reasons": reasons}); err != nil {
		return nil, err
	}
	h, err := armOriginalNativeUpdateHandoff(ctx, root, d, prep, plan, execution, sum, actor, auth)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := h.listener.Close(); !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}()
	volume, err := observeRPMRescueHelperVolume(d, sum, machine.RootFilesystemSHA256)
	if err != nil || volume.Helper != h.armed.Helper {
		return nil, errors.Join(errors.New("armed helper differs from its original ext4 volume and generation"), err)
	}
	if err := nativeUpdateWrite(d, "stopped-helper-volume.json", volume); err != nil {
		return nil, err
	}
	h.stoppedRPM = g
	if err := runStoppedDNF(ctx, h, initial); err != nil {
		return nil, err
	}
	if err := g.check(ctx); err != nil {
		return nil, err
	}
	request.SourceBundle = filepath.Join(plan.retainedPath, "source")
	request.CandidateBundle = filepath.Join(plan.retainedPath, "candidate")
	err = withRetainedRPMRescuePair(ctx, request, ordinary.Native.Source.Artifact.PackageName, plan.retainedPath, func(p *nativeUpdatePreparation, state *nativeRPMStateObservation, lease *nativeRPMConsumerCustody) error {
		after, reason, e := rpmRescueUnrelated(p, state, true)
		if e != nil || after != foreign || reason != reasons || state.Selection != nil {
			return errors.Join(errors.New("completed RPM transaction changed unrelated registrations or reasons"), e)
		}
		plan.rpmState = state
		_, _, meta, e := captureNativeUpdatePayloadWith(ctx, plan, true, true)
		if e != nil || meta != plan.Original.PayloadMetadataSHA256 {
			return errors.Join(errors.New("completed RPM payload or ownership differs"), e)
		}
		shared, e := observeNativeUpdateBuildIDs(ctx, plan, true, true)
		if e != nil || shared != plan.Original.BuildIDUnrelatedSHA256 {
			return errors.Join(errors.New("completed RPM transaction changed unrelated build IDs"), e)
		}
		return lease.source.revalidate(ctx)
	})
	if err != nil {
		return nil, err
	}
	if err := closeNativeUpdateResources(ctx, root, d, sum, h.armed); err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, name := range rpmRescueJournalFiles {
		b, e := readAPKTransitionBytes(d, name, 16<<20)
		if e != nil {
			return nil, e
		}
		files[name] = apkTransitionDigest(b)
	}
	stop()
	pending := rpmRescuePending{Schema: "syswarden-rpm-rescue-pending/v1", Execution: sum, Ordinary: ordinarySHA, Scope: scopeSHA, Candidate: plan.Candidate.Artifact.SHA256, RescueBoot: machine.BootSHA256, Files: files}
	if err := nativeUpdateWrite(d, "stopped-target-pending.json", pending); err != nil {
		return nil, err
	}
	wire, err := readAPKTransitionBytes(d, "stopped-target-pending.json", 32768)
	if err != nil {
		return nil, err
	}
	digest := apkTransitionDigest(wire)
	challenge, err := (rpmRescueReturnBinding{sum, digest, ordinary.ColdProtectionSHA256}).challenge("pending", machine, ordinary.Native, scopeSHA)
	if err != nil {
		return nil, err
	}
	if err := g.check(ctx); err != nil {
		return nil, err
	}
	if _, err := exchangeRPMRescueSessionWire(ctx, g.port, challenge, ordinary.ControllerSHA256, nil); err != nil {
		return nil, err
	}
	return &RPMRescueApplyResult{sum, digest}, nil
}

func sealedRPMRescueFile(name string, reader io.Reader, size int64) (_ *os.File, result error) {
	if size <= 0 || size > nativeRPMQueryFileLimit {
		return nil, errors.New("stopped RPM file size exceeds its bound")
	}
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() {
		if result != nil {
			result = errors.Join(result, f.Close())
		}
	}()
	count, err := io.Copy(f, io.LimitReader(reader, size+1))
	if err != nil || count != size {
		return nil, errors.Join(errors.New("stopped RPM sealed file differs in size"), err)
	}
	if err := f.Chmod(0400); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, err
	}
	_, err = f.Seek(0, io.SeekStart)
	return f, err
}

// Keep each archive and the DNF module on its original pinned directory and mount.
func openRPMRescueFileAt(directory *pinnedServiceDirectory, name string, flags, mode uint64) (*os.File, error) {
	if !safeAssetName(name) {
		return nil, errors.New("invalid stopped RPM file name")
	}
	fd, err := unix.Openat2(directory.fd, name, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Mode:    mode,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(directory.root.Name(), name)), nil
}

func runStoppedDNF(ctx context.Context, h *nativeUpdateHandoff, initial *nativeRPMStateObservation) (result error) {
	artifact := h.plan.Candidate.Artifact
	retain := func(role string, record nativeUpdateArtifactRecord) (*os.File, error) {
		directory, err := openNativeUpdateDirectory(filepath.Join(h.plan.retainedPath, role))
		if err != nil {
			return nil, err
		}
		f, openErr := openRPMRescueFileAt(directory, record.Artifact.Filename, unix.O_RDONLY, 0)
		err = errors.Join(openErr, closeAPKExecutionDirectory(directory))
		if err != nil {
			if f != nil {
				err = errors.Join(err, f.Close())
			}
			return nil, err
		}
		path := filepath.Join(h.plan.retainedPath, role, record.Artifact.Filename)
		if err := verifySecurePackageForInstallation(f, path, record.Artifact, 0); err != nil {
			return nil, errors.Join(err, f.Close())
		}
		return f, nil
	}
	original, err := retain("candidate", h.plan.Candidate)
	if err != nil {
		return err
	}
	defer original.Close()
	sourceArchive, err := retain("source", h.plan.Source)
	if err != nil {
		return err
	}
	defer sourceArchive.Close()
	sourceSize := h.plan.Source.Artifact.Size
	signedSource, err := sealedRPMRescueFile("syswarden-rpm-source", io.NewSectionReader(sourceArchive, 0, sourceSize), sourceSize)
	if err != nil {
		return err
	}
	defer signedSource.Close()
	reference, err := sealedRPMRescueFile("syswarden-rpm-reference", io.NewSectionReader(original, 0, artifact.Size), artifact.Size)
	if err != nil {
		return fmt.Errorf("seal the independent candidate reference: %w", err)
	}
	defer reference.Close()
	// DNF needs a named RPM on a real read-only mount. A memfd on the kernel's
	// internal shmem mount cannot always be exposed by bind-mounting its proc link.
	stage, err := os.MkdirTemp("/run", "syswarden-rpm-archive-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(stage)) }()
	flags := uintptr(unix.MS_NODEV | unix.MS_NOSUID | unix.MS_NOEXEC)
	if err := unix.Mount("tmpfs", stage, "tmpfs", flags, fmt.Sprintf("mode=0700,size=%d", artifact.Size+(1<<20))); err != nil {
		return fmt.Errorf("mount the private RPM archive filesystem: %w", err)
	}
	defer func() { result = errors.Join(result, unix.Unmount(stage, 0)) }()
	stageRoot, err := openNativeUpdateDirectory(stage)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(stageRoot)) }()
	var mounted unix.Statfs_t
	if err := unix.Fstatfs(stageRoot.fd, &mounted); err != nil || mounted.Type != unix.TMPFS_MAGIC ||
		mounted.Flags&(unix.ST_NODEV|unix.ST_NOSUID|unix.ST_NOEXEC|unix.ST_RDONLY) != unix.ST_NODEV|unix.ST_NOSUID|unix.ST_NOEXEC {
		return errors.Join(errors.New("stopped RPM stage is outside its new private tmpfs"), err)
	}
	alias := filepath.Join(stage, artifact.Filename)
	written, err := openRPMRescueFileAt(stageRoot, artifact.Filename, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	count, copyErr := io.Copy(written, io.NewSectionReader(original, 0, artifact.Size))
	if err := errors.Join(copyErr, written.Sync(), written.Close()); err != nil || count != artifact.Size {
		return errors.Join(errors.New("copy the complete retained candidate to the private filesystem"), err)
	}
	python := "import os, sys, stat, struct, importlib.util\nsys.argv[0] = __file__\nos.chdir('/')\nsys.path.extend(('/usr/lib/python3.12/site-packages','/usr/lib64/python3.12/site-packages'))\n" + nativeRPMDNF4SelectionPython + "\n" + nativeRPMRescueVendorPython + "\n" + nativeRPMRuntimeInputsPython + "\n" + rpmRescueDNF4Frontend +
		"\nwith os.fdopen(7,'rb') as wire: values=json.load(wire)\nwith socket.socket(fileno=3) as peer: sys.exit(run_rescue_transaction(values,peer) or 0)\n"
	// DNF identifies the origin of each plugin when unloading erased files.
	// Give its original guard a real, immutable module path on the same mount.
	programPath := filepath.Join(stage, "frontend.py")
	programFile, err := openRPMRescueFileAt(stageRoot, "frontend.py", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(programFile, python)
	if err := errors.Join(writeErr, programFile.Sync(), programFile.Close()); err != nil {
		return err
	}
	if err := unix.Mount("", stage, "", flags|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("seal the named candidate filesystem read-only: %w", err)
	}
	archive, err := openRPMRescueFileAt(stageRoot, artifact.Filename, unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer archive.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(archive.Fd()), &fs); err != nil || fs.Type != unix.TMPFS_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
		return errors.Join(errors.New("named RPM archive is outside the private read-only filesystem"), err)
	}
	if err := verifySecurePackageForInstallation(archive, alias, artifact, 0); err != nil {
		return err
	}
	parent, child, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		return err
	}
	defer parent.Close()
	defer child.Close()
	bundle := []nativeRPMQueryPackageInput{
		{Role: "source", Version: h.plan.Source.Version, Artifact: h.plan.Source.Artifact, ManifestSHA256: h.plan.Source.ManifestSHA256, SignatureSHA256: h.plan.Source.SignatureSHA256},
		{Role: "candidate", Version: h.plan.Candidate.Version, Artifact: artifact, ManifestSHA256: h.plan.Candidate.ManifestSHA256, SignatureSHA256: h.plan.Candidate.SignatureSHA256},
	}
	raw, err := json.Marshal(map[string]any{"requests": bundle, "selection": initial.Selection, "path": alias, "execution": h.digest, "plugins": initial.StoppedPlugins.Plugins, "runtime": initial.StoppedPlugins.Inputs, "program": programPath, "program_sha256": apkTransitionDigest([]byte(python))})
	if err != nil {
		return err
	}
	state, err := sealedRPMRescueFile("syswarden-rpm-inputs", bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	defer state.Close()
	const pythonExecutable = "/usr/bin/python3.12"
	installer, err := holdNativeUpdateInstaller(pythonExecutable)
	if err != nil {
		return err
	}
	defer installer.Close()
	// Python resolves the fixed module name against the private read-only
	// mount before the module restores DNF's system-root working directory.
	cmd := exec.CommandContext(ctx, pythonExecutable, "-I", "-B", "-S", "frontend.py")
	cmd.Dir = fmt.Sprintf("/proc/self/fd/%d", stageRoot.fd)
	cmd.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.ExtraFiles = []*os.File{child, archive, reference, signedSource, state}
	for _, path := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite-shm", "/var/lib/dnf/history.sqlite-shm"} {
		fd, e := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
		if e != nil {
			return fmt.Errorf("retain the original SQLite shared index: %w", e)
		}
		mapping := os.NewFile(uintptr(fd), path)
		defer mapping.Close()
		info, e := mapping.Stat()
		if e != nil {
			return e
		}
		observed, e := nativeRPMQueryInfo(info, 0, 0, false)
		expected, ok := initial.Source[path]
		if e != nil || !ok || observed != expected.Identity {
			return errors.Join(errors.New("stopped SQLite shared index differs before DNF launch"), e)
		}
		sha, e := nativeRPMQueryHash(mapping)
		if e != nil || sha != expected.SHA256 {
			return errors.Join(errors.New("original stopped SQLite shared index bytes differ before DNF launch"), e)
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, mapping)
	}
	programReader, err := openRPMRescueFileAt(stageRoot, "frontend.py", unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer programReader.Close()
	cmd.ExtraFiles = append(cmd.ExtraFiles, programReader)
	var buf qualificationBoundedBuffer
	buf.limit = 16 << 20
	capture, err := prepareAPKNativeOutput(cmd, &buf)
	if err != nil {
		return err
	}
	defer capture.close()
	if err = errors.Join(installer.Validate(), h.stoppedRPM.check(ctx)); err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	closeErr := errors.Join(child.Close(), capture.write.Close())
	native, e := waitNativeUpdateInstaller(ctx, cmd.Process.Pid, h.armed.Coordinator, installer)
	if err = errors.Join(closeErr, e); err != nil {
		return finishAPKNativeProcess(ctx, cmd, capture, err)
	}
	if err = nativeUpdateWrite(h.directory, "native-started.json", nativeUpdateStarted{"syswarden-native-update-started/v1", h.digest, native}); err != nil {
		return finishAPKNativeProcess(ctx, cmd, capture, err)
	}
	handleFD, err := unix.PidfdOpen(native.PID, 0)
	if err != nil {
		return finishAPKNativeProcess(ctx, cmd, capture, err)
	}
	handle := os.NewFile(uintptr(handleFD), "original-dnf4")
	defer handle.Close()
	exchange := nativeDNF4Exchange{execution: h.digest, selected: *initial.Selection, child: native, handle: handle, socket: parent}
	served := make(chan error, 1)
	go func() { served <- h.serve(ctx, native) }()
	var admission error
	for _, stage := range []string{"resolved", "pre-transaction"} {
		bounded, stop := context.WithTimeout(ctx, 40*time.Second)
		var packet *apkRemovalDispatchReceived
		packet, admission = exchange.read(bounded, stage)
		if admission == nil {
			admission = exchange.respond(bounded, packet, stage, func(c context.Context, peer apkNativeProcess, step string) error {
				if peer != native || step != stage {
					return errors.New("different original DNF4 child")
				}
				if e := errors.Join(h.stoppedRPM.check(c), validateNativeRPMQueryInputs(initial.StoppedPlugins.Inputs), nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, true)); e != nil {
					return e
				}
				if err := writeAPKTransitionBytes(h.directory, "stopped-dnf4-"+step+".json", packet.raw); err != nil {
					return err
				}
				return h.stoppedRPM.signal(c, step)
			})
			admission = errors.Join(admission, packet.Close())
		}
		stop()
		if admission != nil {
			break
		}
	}
	if admission != nil {
		_ = stopAPKNativeChild(native.PID)
	}
	waitErr := cmd.Wait()
	_ = h.listener.Close()
	serveErr := <-served
	drainErr := <-capture.done
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	result = errors.Join(admission, waitErr, serveErr, drainErr, ctx.Err())
	if h.phases != 4 || !exchange.consumed || buf.overflow || exit != 0 {
		result = errors.Join(result, errors.New("stopped-target native execution lacks four original phases and completed DNF4"))
	}
	log := buf.Bytes()
	if rpmGuardScriptletFailure.Match(log) {
		result = errors.Join(result, errors.New("RPM reported a failed scriptlet"))
	}
	if err = writeAPKTransitionBytes(h.directory, "native-output.log", log); err != nil {
		result = errors.Join(result, err)
	}
	record := nativeUpdateNativeResult{"syswarden-native-update-result/v1", h.digest, native, exit, result == nil, apkTransitionDigest(log)}
	return errors.Join(result, nativeUpdateWrite(h.directory, "native-result.json", record))
}
