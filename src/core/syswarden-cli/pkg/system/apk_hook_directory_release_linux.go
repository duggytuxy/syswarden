//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

type APKHookDirectoryRelease struct {
	Plan           config.APKHookMarkerReleasePlan `json:"plan"`
	ApprovalSHA256 string                          `json:"approval_sha256"`
	Disposition    string                          `json:"disposition"`
}

type apkHookReleasePhysical struct {
	public      bool
	quarantine  bool
	intent      bool
	quarantined bool
	closed      bool
}

// ReleaseErasedAPKHookDirectory acts only from the original retained executable
// after an exact historical upgrade and positive native package erasure. Other
// configuration and launcher retirement have independent authorities.
func ReleaseErasedAPKHookDirectory(ctx context.Context, execution, approval string) (_ APKHookDirectoryRelease, result error) {
	var empty APKHookDirectoryRelease
	if ctx == nil || os.Geteuid() != 0 || !IsAlpine() || !validSHA256(execution) || approval != "" && !validSHA256(approval) {
		return empty, errors.New("APK hook release requires an exact Alpine recovery selection")
	}
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return empty, err
	}
	arch, err := erasedAPKRecoveryArchive(self)
	if err != nil {
		return empty, err
	}
	expected, err := standalonePayloadDigests()
	if err != nil {
		return empty, err
	}
	payload, err := openExistingPinnedServiceDirectory(arch)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(payload)) }()
	private, err := openExistingPinnedServiceDirectory(apkRecoveryParent)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(private)) }()
	initial, err := inspectStandalonePayload(payload, expected)
	if err != nil || filepath.Base(arch) != "apk-payload-"+initial.digest {
		return empty, errors.Join(errors.New("original APK private payload differs"), err)
	}
	store, err := openAPKLauncherLifecycleStore(ctx, "/", false)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, store.close()) }()
	referenceRaw, err := readAPKTransitionBytes(store.directory, "current.json", 4096)
	var ref apkLauncherLifecycleReference
	if err != nil || decodeAPKTransitionJSON(referenceRaw, &ref) != nil || ref.Schema != apkFreshLauncherSchema || ref.Kind != "execution" || ref.PlanSHA256 != execution || !validSHA256(ref.ReceiptSHA256) {
		return empty, errors.New("APK hook release lacks its current original launcher execution")
	}
	relative := filepath.Join(apkTransitionRoot, "execution-"+execution)
	journal, err := openExistingPinnedServiceDirectory(relative)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(journal)) }()
	planRaw, err := readAPKTransitionBytes(journal, "execution-plan.json", 1<<20)
	var original apkExecutionPlan
	if err != nil || apkTransitionDigest(planRaw) != execution || decodeAPKTransitionJSON(planRaw, &original) != nil || original.HookDirectoryOrigin == nil || original.SourceExecutableFence != nativeHistoricalExecutionFence ||
		original.RuntimeActivationPending || !original.LauncherLineage.Absent || original.LauncherTransfer != nil || original.DatabaseLock == nil || original.CandidateCLISHA256 != expected["bin/syswarden-cli"] {
		return empty, errors.New("APK hook release lacks its original inactive historical execution")
	}
	lock, err := openAPKDatabaseLock(ctx, "/", original.DatabaseLock, true)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	binding, err := config.ReadAPKHookMarkerBinding(journal.root, execution, 0, 0)
	if err != nil {
		return empty, err
	}
	dir, err := openExistingPinnedServiceDirectory("/" + apkTransitionGateDirectory)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	closure, err := readAPKTransitionBytes(journal, "terminal-closed.json", 4096)
	if err != nil {
		return empty, err
	}
	marker, err := readAPKTransitionBytes(journal, config.APKHookDirectoryMarkerRecord, 4096)
	if err != nil {
		return empty, err
	}
	receipt, err := readAPKTransitionBytes(journal, "launcher-custody.json", 1<<20)
	if err != nil || apkTransitionDigest(receipt) != ref.ReceiptSHA256 {
		return empty, errors.New("APK hook release launcher reference differs from its original receipt")
	}
	retirementSHA := ""
	if _, err := journal.root.Lstat("launcher-retirement.json"); err == nil {
		owner, err := inspectAPKLaunchersForRemovalAt(ctx, "/", execution, ref.ReceiptSHA256)
		if err != nil {
			return empty, err
		}
		defer func() { result = errors.Join(result, owner.Close()) }()
		if len(owner.retirement) == 0 || owner.transfer != nil {
			return empty, errors.New("APK hook release has ambiguous launcher retirement")
		}
		retirementSHA = apkTransitionDigest(owner.retirement)
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	var reviewed config.APKHookMarkerReleasePlan
	guard := func() error {
		if err := config.VerifyAPKRecoveryOtherNativeDebt(ctx); err != nil {
			return err
		}
		if err := errors.Join(store.check(), lock.Revalidate(ctx), attestRetainedDirectoryParent(relative, journal, false), attestRetainedDirectoryParent(arch, payload, false), attestRetainedDirectoryParent(apkRecoveryParent, private, false), verifyAPKSharedHookDirectoryOrigin(dir, original.HookDirectoryOrigin)); err != nil {
			return err
		}
		pinfo, err := private.file.Stat()
		if err != nil || pinfo.Mode() != os.ModeDir|0700 {
			return errors.New("APK hook recovery parent is not private")
		}
		latest, err := readAPKTransitionBytes(store.directory, "current.json", 4096)
		if err != nil || !bytes.Equal(latest, referenceRaw) {
			return errors.New("APK hook release launcher lineage changed")
		}
		now, err := inspectStandalonePayload(payload, expected)
		if err != nil || !sameRetainedDirectorySnapshot(initial, now, false) {
			return errors.Join(errors.New("APK hook recovery archive changed"), err)
		}
		running, err := os.Stat("/proc/self/exe")
		named, nerr := payload.root.Lstat("bin/syswarden-cli")
		if err != nil || nerr != nil || !os.SameFile(running, named) {
			return errors.New("APK hook release is not executing the original archived CLI")
		}
		for _, name := range []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-core", "opt/syswarden/bin/syswarden-tui", "var/lib/dpkg", "var/lib/rpm", "usr/lib/sysimage/rpm", "lib/apk/commit_hooks.d"} {
			if _, err := store.anchor.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return errors.Join(errors.New("APK hook release requires the original erased payload and native namespace"), err)
			}
		}
		observed, err := config.VerifyAPKHookReleaseJournal(ctx, execution, original.CandidateCLISHA256, retirementSHA)
		if err != nil {
			return err
		}
		database, err := captureAPKHookDatabase(ctx, "/")
		if err != nil {
			return err
		}
		_, world, err := apkLauncherReadFile(ctx, store.anchor, "etc/apk/world", 1<<20, syscall.S_IFREG|0644, true)
		if err != nil {
			return err
		}
		if err := verifyErasedAPKRegistration(observed, original.CandidateAPKChecksum, world, database, true); err != nil {
			return err
		}
		next := config.APKHookMarkerReleasePlan{Schema: config.APKHookMarkerReleaseSchema, ExecutionSHA256: execution, ClosureSHA256: apkTransitionDigest(closure), MarkerSHA256: apkTransitionDigest(marker), ArchivedPayloadSHA256: initial.digest, WorldSHA256: apkTransitionDigest(world), DatabaseSHA256: apkTransitionDigest(database)}
		if reviewed.ExecutionSHA256 != "" && next != reviewed {
			return errors.New("APK hook release native review changed")
		}
		reviewed = next
		return lock.Revalidate(ctx)
	}
	if err := guard(); err != nil {
		return empty, err
	}
	return finishErasedAPKHookDirectory(ctx, dir, private, binding, reviewed, approval, guard, nil)
}

func readAPKHookReleaseState(dir, private *pinnedServiceDirectory, binding *config.APKHookMarkerBinding, plan config.APKHookMarkerReleasePlan, approval string) (state apkHookReleasePhysical, result error) {
	out := []struct {
		name    string
		present *bool
	}{{"intent", &state.intent}, {"quarantined", &state.quarantined}, {"closed", &state.closed}}
	for _, phase := range out {
		name, err := config.APKHookMarkerReleaseRecordName(plan.ExecutionSHA256, phase.name)
		if err != nil {
			return state, err
		}
		raw, err := readAPKTransitionBytes(private, name, 4096)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return state, err
		}
		want, err := apkExecutionJSON(config.APKHookMarkerReleaseStep{Phase: phase.name, PlanSHA256: approval, Plan: plan})
		if err != nil || !bytes.Equal(want, raw) {
			return state, errors.New("APK hook release record differs from the reviewed native outcome")
		}
		*phase.present = true
	}
	if state.closed && !state.quarantined || state.quarantined && !state.intent {
		return state, errors.New("APK hook release record sequence is incomplete")
	}
	if err := binding.VerifyParent(dir.root); err != nil {
		return state, err
	}
	d, err := dir.root.Open(".")
	if err != nil {
		return state, err
	}
	names, readErr := d.Readdirnames(3)
	closeErr := d.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 1 {
		return state, errors.New("APK hook release requires the exact independent directory inventory")
	}
	if len(names) == 1 {
		var f *os.File
		switch names[0] {
		case binding.Name():
			state.public = true
			f, err = binding.Observe(dir.root, binding.Name(), false)
		case binding.ReleaseName():
			state.quarantine = true
			f, err = binding.ObserveReleaseQuarantine(dir.root)
		default:
			return state, errors.New("APK hook release preserves an unrecognized directory entry")
		}
		if err != nil {
			return state, err
		}
		if err := f.Close(); err != nil {
			return state, err
		}
	}
	switch {
	case state.closed && (state.public || state.quarantine), !state.quarantined && !state.public && !state.quarantine,
		state.quarantined && state.public, state.quarantine && !state.intent:
		return state, errors.New("APK hook release physical state differs from its durable phase")
	}
	return state, nil
}

func finishErasedAPKHookDirectory(ctx context.Context, dir, private *pinnedServiceDirectory, binding *config.APKHookMarkerBinding, plan config.APKHookMarkerReleasePlan, approval string, guard func() error, after func(string) error) (_ APKHookDirectoryRelease, result error) {
	var empty APKHookDirectoryRelease
	if ctx == nil || dir == nil || private == nil || binding == nil || guard == nil || plan.Schema != config.APKHookMarkerReleaseSchema || plan.ExecutionSHA256 != binding.Record.ExecutionSHA256 || !validSHA256(plan.ExecutionSHA256) || !validSHA256(plan.ClosureSHA256) || !validSHA256(plan.MarkerSHA256) || !validSHA256(plan.ArchivedPayloadSHA256) || !validSHA256(plan.WorldSHA256) || !validSHA256(plan.DatabaseSHA256) {
		return empty, errors.New("APK hook release authority unavailable")
	}
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return empty, err
	}
	digest := apkTransitionDigest(raw)
	if approval != "" && approval != digest {
		return empty, errors.New("APK hook release approval differs from the exact current review")
	}
	check := func() error { return errors.Join(ctx.Err(), guard()) }
	step := func(phase string) error {
		if after != nil {
			if err := after(phase); err != nil {
				return err
			}
		}
		return check()
	}
	read := func() (apkHookReleasePhysical, error) {
		if err := check(); err != nil {
			return apkHookReleasePhysical{}, err
		}
		return readAPKHookReleaseState(dir, private, binding, plan, digest)
	}
	publish := func(phase string) error {
		if err := check(); err != nil {
			return err
		}
		name, err := config.APKHookMarkerReleaseRecordName(plan.ExecutionSHA256, phase)
		if err != nil {
			return err
		}
		data, err := apkExecutionJSON(config.APKHookMarkerReleaseStep{Phase: phase, PlanSHA256: digest, Plan: plan})
		if err != nil {
			return err
		}
		return writeAPKHookDirectoryRecord(private, name, data)
	}
	state, err := read()
	if err != nil {
		return empty, err
	}
	out := APKHookDirectoryRelease{Plan: plan, ApprovalSHA256: digest, Disposition: "original-marker-present"}
	if state.closed {
		out.Disposition = "original-directory-preserved-marker-names-absent"
		return out, nil
	}
	if state.intent {
		out.Disposition = "interrupted-release"
	}
	if approval == "" {
		return out, nil
	}
	if !state.intent {
		if err := publish("intent"); err != nil {
			return empty, err
		}
		if err := step("intent"); err != nil {
			return empty, err
		}
	}
	state, err = read()
	if err != nil {
		return empty, err
	}
	if state.public {
		held, err := binding.Observe(dir.root, binding.Name(), false)
		if err != nil {
			return empty, err
		}
		defer func() { result = errors.Join(result, held.Close()) }()
		if _, err := read(); err != nil {
			return empty, err
		}
		if err := unix.Renameat2(dir.fd, binding.Name(), dir.fd, binding.ReleaseName(), unix.RENAME_NOREPLACE); err != nil {
			return empty, err
		}
		moved, err := binding.ObserveReleaseQuarantine(dir.root)
		if err != nil {
			restore := unix.Renameat2(dir.fd, binding.ReleaseName(), dir.fd, binding.Name(), unix.RENAME_NOREPLACE)
			return empty, errors.Join(err, restore, dir.sync())
		}
		if err := errors.Join(moved.Close(), dir.sync(), step("renamed")); err != nil {
			return empty, err
		}
	}
	state, err = read()
	if err != nil {
		return empty, err
	}
	if !state.quarantined {
		if !state.quarantine {
			return empty, errors.New("APK marker quarantine lacks its original object")
		}
		if err := publish("quarantined"); err != nil {
			return empty, err
		}
		if err := step("quarantined"); err != nil {
			return empty, err
		}
	}
	state, err = read()
	if err != nil {
		return empty, err
	}
	if state.quarantine {
		held, err := binding.ObserveReleaseQuarantine(dir.root)
		if err != nil {
			return empty, err
		}
		defer func() { result = errors.Join(result, held.Close()) }()
		if _, err := read(); err != nil {
			return empty, err
		}
		named, err := dir.root.Lstat(binding.ReleaseName())
		original, statErr := held.Stat()
		if err != nil || statErr != nil || !os.SameFile(named, original) {
			return empty, errors.New("APK hook release lost its exact named quarantine")
		}
		if err := unix.Unlinkat(dir.fd, binding.ReleaseName(), 0); err != nil {
			return empty, err
		}
		info, err := held.Stat()
		if err != nil {
			return empty, err
		}
		id, err := apkLauncherIdentity(info)
		if err != nil || id.Links != 0 {
			return empty, errors.New("original APK marker was not unlinked")
		}
		if err := errors.Join(dir.sync(), step("unlinked")); err != nil {
			return empty, err
		}
	}
	state, err = read()
	if err != nil || state.public || state.quarantine {
		return empty, errors.Join(errors.New("APK hook marker names are not both absent"), err)
	}
	if err := dir.sync(); err != nil {
		return empty, err
	}
	if err := publish("closed"); err != nil {
		return empty, err
	}
	state, err = read()
	if err != nil || !state.closed {
		return empty, errors.Join(errors.New("APK marker release closure was not observed"), err)
	}
	out.Disposition = "original-directory-preserved-marker-names-absent"
	return out, nil
}
