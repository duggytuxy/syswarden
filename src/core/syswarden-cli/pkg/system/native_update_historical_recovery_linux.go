//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
)

const nativeSourceRestorationAction = "restore-exact-source-execute-permissions-before-any-native-dispatch"

type nativeUpdateSourceRestoration struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	Action          string                      `json:"action"`
	Observation     nativeUpdateObservation     `json:"observation"`
	Executable      nativeActivationRuntimeFile `json:"executable"`
	Evidence        map[string]string           `json:"evidence"`
	Armed           *nativeUpdateArmed          `json:"armed,omitempty"`
}

type nativeUpdateSourceRestored struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	ApprovalSHA256  string                      `json:"approval_sha256"`
	Original        nativeActivationRuntimeFile `json:"original"`
	Restored        nativeActivationRuntimeFile `json:"restored"`
	Observation     nativeUpdateObservation     `json:"observation"`
}

type nativeUpdateSourceRestorationClosed struct {
	Schema          string            `json:"schema"`
	ExecutionSHA256 string            `json:"execution_sha256"`
	Action          string            `json:"action"`
	Records         map[string]string `json:"records"`
}

func openNativeHistoricalRestoration(ctx context.Context, intent nativeHistoricalExecutableIntent) (*nativeHistoricalExecutable, error) {
	return openNativeHistoricalRestorationAt(ctx, "/", intent)
}

func openNativeHistoricalRestorationAt(ctx context.Context, host string, intent nativeHistoricalExecutableIntent) (owner *nativeHistoricalExecutable, result error) {
	if ctx == nil || intent.Contract != nativeHistoricalExecutionFence || intent.Path != qualificationPackageCLIPath {
		return nil, errors.New("historical source restoration intent is unsupported")
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return nil, err
	}
	owner = &nativeHistoricalExecutable{root: root, path: intent.Path, original: intent.Original}
	retained := owner
	defer func() {
		if result != nil {
			result = errors.Join(result, retained.Close())
			owner = nil
		}
	}()
	for _, name := range []string{"opt", "opt/syswarden", "opt/syswarden/bin"} {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode().Perm()&0022 != 0 || st.Uid != intent.Original.Identity.UID || st.Gid != intent.Original.Identity.GID {
			return nil, errors.New("historical source restoration ancestry is unsafe")
		}
	}
	probe, err := root.OpenFile(intent.Path, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	statErr := unix.Fstatfs(int(probe.Fd()), &fs)
	closeErr := probe.Close()
	if statErr != nil || closeErr != nil || !historicalNativeFilesystem(fs.Type) {
		return nil, errors.Join(errors.New("historical source restoration filesystem is unqualified"), statErr, closeErr)
	}
	owner.file, err = root.OpenFile(intent.Path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	owner.fenced, err = historicalNativeFile(owner.file)
	if err != nil {
		return nil, err
	}
	actual := owner.fenced
	if actual.Identity.Mode != intent.FencedMode && actual.Identity.Mode != intent.Original.Identity.Mode {
		return nil, errors.New("historical recovery preserves changed source permissions")
	}
	actual.Identity.Mode = intent.Original.Identity.Mode
	actual.Identity.ChangedSec = intent.Original.Identity.ChangedSec
	actual.Identity.ChangedNS = intent.Original.Identity.ChangedNS
	if actual != intent.Original {
		return nil, errors.New("historical recovery preserves a changed original inode or payload")
	}
	if owner.fenced.Identity.Mode == intent.Original.Identity.Mode {
		if err := attestHistoricalNativeExecExclusion(ctx, owner.file); err != nil {
			return nil, err
		}
	}
	// This short lease independently excludes any existing executable/read handle.
	// Retained write access supplies exclusion after release under the witnessed
	// kernel/filesystem contract; no lease is held across independent observers.
	if _, err := unix.FcntlInt(owner.file.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(owner.file.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
		return nil, err
	}
	if err := owner.Validate(false); err != nil {
		return nil, err
	}
	return owner, ctx.Err()
}

func nativeSourceRecoveryEvidence(d *pinnedServiceDirectory) (map[string]string, error) {
	evidence := map[string]string{}
	for _, name := range []string{"execution-plan.json", "execution-approval.json", "source-fence-intent.json", "source-fenced.json", "armed.json"} {
		raw, err := readAPKTransitionBytes(d, name, 16<<20)
		if errors.Is(err, os.ErrNotExist) && (name == "source-fenced.json" || name == "armed.json") {
			continue
		}
		if err != nil {
			return nil, err
		}
		evidence[name] = apkTransitionDigest(raw)
	}
	return evidence, nil
}

func nativeSourceRecoveryArmed(root, d *pinnedServiceDirectory, digest string, execution nativeUpdateExecution, intent nativeUpdateHistoricalFenceIntent) (*nativeUpdateArmed, error) {
	var armed nativeUpdateArmed
	_, err := nativeUpdateRead(d, "armed.json", &armed)
	if errors.Is(err, os.ErrNotExist) {
		for _, item := range []struct {
			root *os.Root
			name string
		}{{root.root, "active-hook"}, {d.root, nativeUpdateSocket}} {
			if _, err := item.root.Lstat(item.name); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("historical recovery preserves resources lacking their original armed identity")
			}
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if armed.Schema != nativeUpdateHandoffSchema || armed.ExecutionSHA256 != digest || armed.Coordinator != intent.Coordinator || armed.Helper.SHA256 != execution.CandidateCLISHA256 {
		return nil, errors.New("historical recovery armed identity differs")
	}
	helper, err := nativeUpdateHelperIdentity(d, execution.CandidateCLISHA256)
	if err != nil || helper != armed.Helper {
		return nil, errors.Join(errors.New("historical recovery candidate helper changed"), err)
	}
	return &armed, nil
}

func closeNativeSourceRecoveryResources(ctx context.Context, root, d *pinnedServiceDirectory, armed *nativeUpdateArmed) error {
	if armed == nil {
		return ctx.Err()
	}
	for _, item := range []struct {
		root *pinnedServiceDirectory
		name string
	}{{root, "active-hook"}, {d, nativeUpdateSocket}} {
		info, err := item.root.root.Lstat(item.name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if item.name == "active-hook" {
			current, err := readAPKNativeHookMode(item.root.root, item.name, 0700)
			if err != nil || !reflect.DeepEqual(current, armed.Dispatcher) {
				return errors.New("historical recovery dispatcher ownership changed")
			}
		} else if info.Mode()&os.ModeSocket == 0 || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != armed.Socket {
			return errors.New("historical recovery socket ownership changed")
		}
		if err := item.root.root.Remove(item.name); err != nil {
			return err
		}
		if err := item.root.sync(); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func recoverNativeUpdateUnattemptedFence(ctx context.Context, root, d *pinnedServiceDirectory, digest string, plan *nativeUpdatePreparation, execution nativeUpdateExecution, approvalSHA string, nft func(context.Context) (string, error)) (_ *NativeUpdateReview, result error) {
	if err := nativeUpdateHistoricalInventory(d); err != nil {
		return nil, err
	}
	intent, _, err := readNativeUpdateHistoricalIntent(ctx, d, digest, plan, execution)
	if err != nil {
		return nil, err
	}
	if _, err := d.root.Lstat("source-restoration-closed.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("historical source restoration is already closed or ambiguous")
	}
	monitor, err := holdNativeUpdateMonitor(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, monitor.Close()) }()
	owner, err := openNativeHistoricalRestoration(ctx, intent.Fence)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, owner.Close()) }()
	plan.historical = owner
	current, err := stableNativeUpdateObservation(ctx, plan, false, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, false); err != nil {
		return nil, err
	}
	evidence, err := nativeSourceRecoveryEvidence(d)
	if err != nil {
		return nil, err
	}
	armed, err := nativeSourceRecoveryArmed(root, d, digest, execution, intent)
	if err != nil {
		return nil, err
	}
	review := nativeUpdateSourceRestoration{"syswarden-native-source-restoration-review/v1", digest, nativeSourceRestorationAction, current, owner.original, evidence, armed}
	raw, err := apkExecutionJSON(review)
	if err != nil {
		return nil, err
	}
	hash := apkTransitionDigest(raw)
	if approvalSHA == "" {
		return &NativeUpdateReview{SHA256: hash, Record: raw, RuntimeActivationPending: false}, nil
	}
	if hash != approvalSHA {
		return nil, errors.New("historical source recovery requires a fresh exact review approval")
	}
	if _, err := d.root.Lstat("source-restoration-approval.json"); err == nil {
		retained, err := readAPKTransitionBytes(d, "source-restoration-approval.json", 16<<20)
		if err != nil || apkTransitionDigest(retained) != hash {
			return nil, errors.New("historical source recovery approval differs from retained intent")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := writeAPKTransitionBytes(d, "source-restoration-approval.json", raw); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	if err := nativeUpdateHistoricalUnattempted(d); err != nil {
		return nil, err
	}
	if err := owner.Validate(false); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := owner.restoreOriginalPermissions(); err != nil {
		return nil, err
	}
	current, err = stableNativeUpdateObservation(ctx, plan, false, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, false); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	restored := nativeUpdateSourceRestored{"syswarden-native-source-restored/v1", digest, hash, owner.original, owner.fenced, current}
	if _, err := d.root.Lstat("source-restored.json"); err == nil {
		var retained nativeUpdateSourceRestored
		if _, err := nativeUpdateRead(d, "source-restored.json", &retained); err != nil || !reflect.DeepEqual(retained, restored) {
			return nil, errors.New("historical restored source witness changed")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := nativeUpdateWrite(d, "source-restored.json", restored); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	if err := closeNativeSourceRecoveryResources(ctx, root, d, armed); err != nil {
		return nil, err
	}
	if err := nativeUpdateHistoricalUnattempted(d); err != nil {
		return nil, err
	}
	records, err := nativeSourceRecoveryEvidence(d)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"source-restoration-approval.json", "source-restored.json"} {
		raw, err := readAPKTransitionBytes(d, name, 16<<20)
		if err != nil {
			return nil, err
		}
		records[name] = apkTransitionDigest(raw)
	}
	closed := nativeUpdateSourceRestorationClosed{"syswarden-native-source-restoration-closed/v1", digest, nativeSourceRestorationAction, records}
	if err := nativeUpdateWrite(d, "source-restoration-closed.json", closed); err != nil {
		return nil, err
	}
	return &NativeUpdateReview{SHA256: hash, Record: raw, RuntimeActivationPending: false}, nil
}
