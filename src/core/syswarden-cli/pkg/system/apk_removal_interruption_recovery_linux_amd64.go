//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
	"syswarden-cli/pkg/preparationdebt"
	"syswarden-cli/pkg/sshpolicy"
)

// APKPreparationInterruptionReview describes prospective retirement metadata
// and gate cleanup. Its approval is specific to one boot and one catalog tail.
type APKPreparationInterruptionReview struct {
	Schema          string                   `json:"schema"`
	Stage           string                   `json:"stage"`
	Transaction     string                   `json:"transaction"`
	IntentSHA256    string                   `json:"intent_sha256"`
	CommitSHA256    string                   `json:"commit_sha256,omitempty"`
	ScopeSHA256     string                   `json:"scope_sha256"`
	OriginalBootID  string                   `json:"original_boot_id"`
	CurrentBootID   string                   `json:"current_boot_id"`
	CatalogIdentity preparationdebt.Identity `json:"catalog_identity"`
	ArchiveIdentity preparationdebt.Identity `json:"source_identity"`
	HeadIdentity    preparationdebt.Identity `json:"head_identity"`
	HeadSHA256      string                   `json:"head_sha256"`
	ActivePresent   bool                     `json:"active_present"`
	GatePresent     bool                     `json:"gate_present"`
	ProtocolPresent bool                     `json:"protocol_present"`
	Disposition     string                   `json:"disposition"`
	Actions         []string                 `json:"actions,omitempty"`
	ApprovalSHA256  string                   `json:"approval_sha256,omitempty"`
}

func apkPreparationInterruptionPlan(r *preparationdebt.InterruptionReview, boot string) (*APKPreparationInterruptionReview, error) {
	if r == nil || !apkRemovalBootIDPattern.MatchString(boot) || boot == "00000000-0000-0000-0000-000000000000" {
		return nil, errors.New("APK preparation recovery requires the current kernel boot")
	}
	p := &APKPreparationInterruptionReview{
		Schema: "syswarden-apk-preparation-interruption-review/v1", Stage: r.Stage, Transaction: r.Transaction,
		IntentSHA256: r.IntentSHA256, CommitSHA256: r.CommitSHA256, ScopeSHA256: r.ScopeSHA256,
		OriginalBootID: r.OriginalBootID, CurrentBootID: boot, CatalogIdentity: r.CatalogIdentity,
		ArchiveIdentity: r.ArchiveIdentity, HeadIdentity: r.HeadIdentity, HeadSHA256: preparationdebt.Digest(r.HeadRaw),
		ActivePresent: r.ActivePresent, GatePresent: r.GatePresent, ProtocolPresent: r.ProtocolPresent,
	}
	switch {
	case r.ActivePresent || r.Stage != preparationdebt.InterruptionCommitRecordOnly && r.Stage != preparationdebt.InterruptionCommitLinked:
		p.Disposition = "incomplete-retirement-preserve-evidence"
	case r.ProtocolPresent:
		p.Disposition = "runtime-namespace-remains"
	case r.Stage == preparationdebt.InterruptionCommitLinked && !r.GatePresent && boot == r.OriginalBootID:
		p.Disposition = "catalog-linked-and-gate-absent"
	case boot == r.OriginalBootID:
		p.Disposition = "original-boot-owner-loss-unproven"
	default:
		p.Disposition = "terminal-recovery"
		if r.Stage == preparationdebt.InterruptionCommitRecordOnly {
			p.Actions = append(p.Actions, "append-verified-commit-head")
		}
		if r.GatePresent {
			p.Actions = append(p.Actions, "remove-exact-original-gate")
		}
		p.Actions = append(p.Actions, "sync-and-verify-terminal-closure")
		raw, err := apkExecutionJSON(p)
		if err != nil {
			return nil, err
		}
		p.ApprovalSHA256 = apkTransitionDigest(raw)
	}
	return p, nil
}

func InspectAPKPreparationInterruption(ctx context.Context, record string) (*APKPreparationInterruptionReview, error) {
	r, err := preparationdebt.InspectInterruption(ctx, "/", record)
	if err != nil {
		return nil, err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		return nil, err
	}
	p, err := apkPreparationInterruptionPlan(r, boot)
	if err != nil || p.ApprovalSHA256 == "" {
		return p, err
	}
	if err := config.VerifyAPKPreparationRecoveryOtherDebt(ctx); err != nil {
		return nil, err
	}
	if present, err := InspectRemovalTombstone(); err != nil || present {
		return nil, errors.Join(errors.New("APK preparation recovery found an independent removal in progress"), err)
	}
	if err := checkAPKPreparationRestoredFiles(ctx, "/", r); err != nil {
		return nil, err
	}
	if err := checkAPKPreparationRecoveryGate("/", r); err != nil {
		return nil, err
	}
	return p, nil
}

func checkAPKPreparationRestoredFiles(ctx context.Context, host string, r *preparationdebt.InterruptionReview) (result error) {
	root, err := os.OpenRoot(host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	paths := []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath, "etc/apk/world", "lib/apk/db/installed"}
	files := append(append([]preparationdebt.InterruptionFile(nil), r.Images...), r.World, r.Database)
	if len(files) != len(paths) {
		return errors.New("APK preparation recovery lacks the three restored image records")
	}
	for i, expected := range files {
		if expected.Path != paths[i] {
			return errors.New("APK preparation recovery file is outside the original selection")
		}
		actual, _, err := apkLauncherReadFile(ctx, root, expected.Path, maximumAPKExecutionHelperBytes, expected.Identity.Mode, false)
		if err != nil || preparationdebt.Identity(actual.Identity) != expected.Identity || actual.SHA256 != expected.SHA256 {
			return errors.Join(errors.New("APK preparation restored file or native state changed: "+expected.Path), err)
		}
	}
	return ctx.Err()
}

func checkAPKPreparationRecoveryGate(host string, r *preparationdebt.InterruptionReview) (result error) {
	parents := []string{".", "etc", "etc/apk", apkTransitionGateDirectory}
	if r.Gate.Path != apkTransitionGateDirectory+"/"+apkRemovalGateName || len(r.GateParents) != len(parents) {
		return errors.New("APK preparation recovery lacks the original gate ancestry")
	}
	for i, expected := range r.GateParents {
		if expected.Path != parents[i] {
			return errors.New("APK preparation recovery gate parent differs from its fixed selection")
		}
		info, err := os.Lstat(filepath.Join(host, expected.Path))
		id, idErr := apkLauncherIdentity(info)
		if err != nil || idErr != nil || !apkLauncherSameParent(id, apkTransitionIdentity(expected.Identity)) {
			return errors.Join(errors.New("APK preparation recovery gate parent changed"), err, idErr)
		}
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.file.Close(), parent.root.Close()) }()
	if !r.GatePresent {
		if _, err := parent.root.Lstat(apkRemovalGateName); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK preparation recovery expected the gate to remain absent"), err)
		}
		return nil
	}
	gate, err := readAPKNativeHook(parent.root, apkRemovalGateName)
	if err != nil || preparationdebt.Identity(gate.Identity) != r.Gate.Identity || !bytes.Equal(gate.Content, r.Gate.Content) {
		return errors.Join(errors.New("APK preparation recovery preserves a changed gate"), err)
	}
	return nil
}

func FinishAPKPreparationInterruption(ctx context.Context, commit, approval string) (result error) {
	if ctx == nil || !validSHA256(commit) || !validSHA256(approval) || os.Getuid() != 0 || os.Getgid() != 0 || os.Geteuid() != 0 || os.Getegid() != 0 || !IsAlpine() {
		return errors.New("APK preparation recovery requires the root Alpine host and reviewed commit and approval")
	}
	if err := config.VerifyAPKPreparationRecoveryOtherDebt(ctx); err != nil {
		return err
	}
	// Standalone removal acquires this same existing directory flock before
	// publishing its barrier. Hold it through normal admission after cleanup.
	lifecycle, err := sshpolicy.AcquireRemovalLifecycle(ctx)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lifecycle.Close()) }()
	if err := lifecycle.RequireNoRemoval(); err != nil {
		return err
	}
	if err := finishAPKPreparationUnderLocks(ctx, "/", commit, approval); err != nil {
		return err
	}
	// Ordinary readers take an independent shared catalog lock. Run the real
	// admission only after all recovery references have closed successfully.
	return errors.Join(lifecycle.RequireNoRemoval(), config.VerifyNativeUpdateDebt(ctx))
}

func finishAPKPreparationUnderLocks(ctx context.Context, host, commit, approval string) (result error) {
	before, err := preparationdebt.InspectInterruption(ctx, host, commit)
	if err != nil {
		return err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		return err
	}
	p, err := apkPreparationInterruptionPlan(before, boot)
	if err != nil || p.ApprovalSHA256 != approval {
		return errors.Join(errors.New("APK preparation recovery differs from the reviewed boot, catalog or actions"), err)
	}
	catalog, err := openExistingPinnedServiceDirectory(filepath.Join(host, preparationdebt.CatalogRoot))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, catalog.file.Close(), catalog.root.Close()) }()
	info, err := catalog.file.Stat()
	if err != nil || preparationdebt.Identity(apkRetirementDirectoryIdentity(info)) != before.CatalogIdentity {
		return errors.Join(errors.New("APK preparation catalog changed before exclusive inspection"), err)
	}
	if err := unix.Flock(catalog.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Join(errors.New("APK preparation catalog is busy"), err)
	}
	archive, err := openExistingPinnedServiceDirectory(filepath.Join(catalog.root.Name(), preparationdebt.EntryName(1), "archive"))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, archive.file.Close(), archive.root.Close()) }()
	info, err = archive.file.Stat()
	if err != nil || preparationdebt.Identity(apkRetirementDirectoryIdentity(info)) != before.ArchiveIdentity {
		return errors.Join(errors.New("APK preparation archive changed before exclusive inspection"), err)
	}
	if err := unix.Flock(archive.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Join(errors.New("APK preparation archive is busy"), err)
	}
	read := func() (*preparationdebt.InterruptionReview, error) {
		if err := errors.Join(checkAPKRetirementDirectoryLock(ctx, catalog), checkAPKRetirementDirectoryLock(ctx, archive)); err != nil {
			return nil, err
		}
		r, err := preparationdebt.InspectHeldInterruption(ctx, host, catalog.file, commit)
		if err != nil {
			return nil, err
		}
		info, err := archive.file.Stat()
		if err != nil || preparationdebt.Identity(apkRetirementDirectoryIdentity(info)) != r.ArchiveIdentity || r.CommitSHA256 != commit || r.ActivePresent || r.ProtocolPresent {
			return nil, errors.Join(errors.New("APK preparation recovery lost its original archived terminal or found live residue"), err)
		}
		return r, nil
	}
	r, err := read()
	if err != nil || !reflect.DeepEqual(r, before) {
		return errors.Join(errors.New("APK preparation recovery changed during exclusive lock acquisition"), err)
	}
	lockPlan := apkDatabaseLockProposal{Schema: apkDatabaseLockSchema, Lock: apkTransitionIdentity(r.Lock)}
	for _, v := range r.LockParents {
		lockPlan.Parents = append(lockPlan.Parents, apkTransitionHostEntry{Path: v.Path, Identity: apkTransitionIdentity(v.Identity)})
	}
	lock, err := openAPKDatabaseLock(ctx, host, &lockPlan, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	verify := func(current *preparationdebt.InterruptionReview) error {
		if err := config.VerifyAPKPreparationRecoveryOtherDebt(ctx); err != nil {
			return err
		}
		if err := lock.Revalidate(ctx); err != nil {
			return err
		}
		if err := checkAPKPreparationRestoredFiles(ctx, host, current); err != nil {
			return err
		}
		if err := checkAPKPreparationRecoveryGate(host, current); err != nil {
			return err
		}
		fresh, err := read()
		if err != nil || !reflect.DeepEqual(fresh, current) {
			return errors.Join(errors.New("APK preparation recovery catalog or residue changed while checking live state"), err)
		}
		return ctx.Err()
	}
	if err := verify(r); err != nil {
		return err
	}
	if r.Stage == preparationdebt.InterruptionCommitRecordOnly {
		if err := appendAPKPreparationCommitHead(ctx, catalog, r); err != nil {
			return err
		}
		linked, err := read()
		if err != nil || linked.Stage != preparationdebt.InterruptionCommitLinked || linked.GatePresent != r.GatePresent || !bytes.Equal(linked.HeadRaw, append(bytes.Clone(r.HeadRaw), r.NextHeadRaw...)) {
			return errors.Join(errors.New("APK preparation recovery could not confirm the linked commit"), err)
		}
		r = linked
		if err := verify(r); err != nil {
			return err
		}
	}
	// A prior run can stop after a visible append or unlink and before fsync.
	// Linkage alone never certifies that the previous writer synced its data.
	if err := syncAPKPreparationRecoveryCatalog(ctx, catalog, r); err != nil {
		return err
	}
	if r.GatePresent {
		if err := removeAPKPreparationRecoveryGate(ctx, host, r); err != nil {
			return err
		}
	}
	gateParent, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, gateParent.file.Close(), gateParent.root.Close()) }()
	info, err = gateParent.file.Stat()
	if err != nil || !apkLauncherSameParent(apkRetirementDirectoryIdentity(info), apkTransitionIdentity(r.GateParents[len(r.GateParents)-1].Identity)) {
		return errors.Join(errors.New("APK preparation gate parent changed before confirming its namespace"), err)
	}
	if err := gateParent.sync(); err != nil {
		return err
	}
	final, err := read()
	if err != nil || final.Stage != preparationdebt.InterruptionCommitLinked || final.GatePresent || !bytes.Equal(final.HeadRaw, r.HeadRaw) {
		return errors.Join(errors.New("APK preparation recovery could not confirm terminal gate cleanup"), err)
	}
	return verify(final)
}

func syncAPKPreparationRecoveryCatalog(ctx context.Context, catalog *pinnedServiceDirectory, r *preparationdebt.InterruptionReview) (result error) {
	head, err := catalog.root.OpenFile("head.log", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, head.Close()) }()
	if err := checkAPKRetirementFile(ctx, catalog.root, "head.log", apkRetirementFile{file: head, identity: apkTransitionIdentity(r.HeadIdentity), sha: preparationdebt.Digest(r.HeadRaw)}); err != nil {
		return err
	}
	entry, err := openExistingPinnedServiceDirectory(filepath.Join(catalog.root.Name(), preparationdebt.EntryName(1)))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, entry.file.Close(), entry.root.Close()) }()
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(catalog.root.Name()))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.file.Close(), parent.root.Close()) }()
	return errors.Join(head.Sync(), entry.sync(), catalog.sync(), parent.sync())
}

func appendAPKPreparationCommitHead(ctx context.Context, catalog *pinnedServiceDirectory, r *preparationdebt.InterruptionReview) (result error) {
	if r.Stage != preparationdebt.InterruptionCommitRecordOnly || !validSHA256(r.CommitSHA256) || !validSHA256(r.IntentSHA256) {
		return errors.New("APK preparation recovery can append only a missing terminal commit checkpoint")
	}
	first, err := preparationdebt.CanonicalBytes(preparationdebt.Head{Schema: preparationdebt.HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: r.IntentSHA256})
	next, encodeErr := preparationdebt.CanonicalBytes(preparationdebt.Head{Schema: preparationdebt.HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: preparationdebt.Digest(first), RecordSHA256: r.CommitSHA256})
	if err != nil || encodeErr != nil || !bytes.Equal(first, r.HeadRaw) || !bytes.Equal(next, r.NextHeadRaw) {
		return errors.Join(errors.New("APK preparation recovery head is outside its exact two-row contract"), err, encodeErr)
	}
	head, err := catalog.root.OpenFile("head.log", os.O_RDWR|os.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, head.Close()) }()
	row := apkRetirementFile{file: head, identity: apkTransitionIdentity(r.HeadIdentity), sha: preparationdebt.Digest(first)}
	if err := checkAPKRetirementFile(ctx, catalog.root, "head.log", row); err != nil {
		return err
	}
	n, err := head.Write(next)
	if err != nil || n != len(next) {
		return errors.Join(errors.New("APK preparation terminal checkpoint append was incomplete"), io.ErrShortWrite, err)
	}
	return errors.Join(head.Sync(), catalog.file.Sync())
}

func removeAPKPreparationRecoveryGate(ctx context.Context, host string, r *preparationdebt.InterruptionReview) (result error) {
	parent, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.file.Close(), parent.root.Close()) }()
	file, err := parent.root.OpenFile(apkRemovalGateName, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	gate, err := readAPKNativeHook(parent.root, apkRemovalGateName)
	if err != nil || preparationdebt.Identity(gate.Identity) != r.Gate.Identity || !bytes.Equal(gate.Content, r.Gate.Content) || ctx.Err() != nil {
		return errors.Join(errors.New("APK preparation recovery gate changed before removal"), err, ctx.Err())
	}
	if err := attestRetainedDirectoryParent(parent.root.Name(), parent, false); err != nil {
		return err
	}
	info, err := parent.file.Stat()
	if err != nil || len(r.GateParents) != 4 || !apkLauncherSameParent(apkRetirementDirectoryIdentity(info), apkTransitionIdentity(r.GateParents[3].Identity)) {
		return errors.Join(errors.New("APK preparation recovery gate directory differs from its recorded parent"), err)
	}
	if err := apkRemovalFirstHookRemoveOriginal(parent, apkRemovalGateName, file, apkTransitionIdentity(r.Gate.Identity)); err != nil {
		return err
	}
	return parent.file.Sync()
}
