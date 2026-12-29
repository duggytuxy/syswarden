//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	apkParentCreated  = "managed-hook-parent-created.json"
	apkParentStage    = "managed-hook-parent-stage"
	apkParentShared   = "managed-hook-parent-shared.json"
	apkParentWithdraw = "managed-hook-parent-withdrawal.json"
	apkParentRetired  = "managed-hook-retired-parent"
)

type apkManagedDirectoryCreation struct {
	Schema    string               `json:"schema"`
	Plan      string               `json:"intent_sha256"`
	Submitted string               `json:"submission_sha256"`
	Ancestor  apkManagedHookParent `json:"original_ancestor"`
	Created   apkManagedHookParent `json:"created_directory"`
}

func apkHasSharedDirectoryClaim(records map[string]apkLauncherRegistration) bool {
	for _, r := range records {
		for p := range r.entries {
			if p == apkTransitionGateDirectory || strings.HasPrefix(p, apkTransitionGateDirectory+"/") {
				return true
			}
		}
	}
	return false
}

func (s *apkLauncherLifecycleStore) captureManagedHookOrigin(records map[string]apkLauncherRegistration) (apkManagedHookParent, error) {
	var empty apkManagedHookParent
	ancestor, origin, err := s.openManagedDirectory("etc/apk")
	if err != nil {
		return empty, err
	}
	defer ancestor.close()
	if _, err := ancestor.root.Lstat("commit_hooks.d"); errors.Is(err, os.ErrNotExist) {
		if apkHasSharedDirectoryClaim(records) {
			return empty, errors.New("missing shared APK directory or child already has a native owner; recover through that owner")
		}
		origin.Absent = true
		return origin, s.check()
	} else if err != nil {
		return empty, err
	}
	dir, origin, err := s.openManagedHookParent()
	if err != nil {
		return empty, err
	}
	defer dir.close()
	if _, err := dir.root.Lstat(apkManagedHookName); !errors.Is(err, os.ErrNotExist) {
		return empty, errors.Join(errors.New("fresh APK recovery hook path is occupied or ambiguous"), err)
	}
	return origin, s.check()
}

func captureManagedHookOriginAt(ctx context.Context, host string) (_ *apkManagedHookParent, result error) {
	anchor, err := openAPKLauncherLifecycleAnchor(ctx, host)
	if err != nil {
		return nil, err
	}
	s := &apkLauncherLifecycleStore{ctx: ctx, host: host, anchor: anchor}
	defer func() { result = errors.Join(result, s.close()) }()
	_, db, err := apkLauncherReadFile(ctx, anchor, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, unix.S_IFREG|0644, true)
	if err != nil {
		return nil, err
	}
	records, err := parseAPKLauncherRegistrations(db)
	if err != nil {
		return nil, err
	}
	if err := refuseAPKManagedHookClaim(records); err != nil {
		return nil, err
	}
	origin, err := s.captureManagedHookOrigin(records)
	return &origin, err
}

func inspectManagedDirectory(directory *pinnedServiceDirectory) (apkManagedHookParent, error) {
	info, err := directory.file.Stat()
	if err != nil {
		return apkManagedHookParent{}, err
	}
	id, err := apkLauncherIdentity(info)
	if err != nil {
		return apkManagedHookParent{}, err
	}
	birth, err := apkGateBirthOf(directory.file)
	if err != nil {
		return apkManagedHookParent{}, err
	}
	return apkManagedHookParent{Device: id.Device, Inode: id.Inode, Mode: id.Mode, Birth: birth}, verifyAPKPublicationParent(directory, id)
}

func readManagedDirectoryCreation(journal *pinnedServiceDirectory, original apkManagedHookParent, plan, submitted string) (apkManagedDirectoryCreation, string, error) {
	var c apkManagedDirectoryCreation
	raw, err := readAPKTransitionBytes(journal, apkParentCreated, 4096)
	if err != nil {
		return c, "", err
	}
	if decodeAPKTransitionJSON(raw, &c) != nil || !original.Absent || c.Schema != apkManagedHookSchema || c.Plan != plan || c.Submitted != submitted || c.Ancestor != original ||
		c.Created.Absent || c.Created.Mode != unix.S_IFDIR|0755 || c.Created.Device != original.Device || c.Created.Inode == 0 || c.Created.Birth.Seconds <= 0 || c.Created.Birth.Nanoseconds >= 1e9 {
		return c, "", errors.New("created APK hook directory has no exact fresh transaction")
	}
	return c, apkTransitionDigest(raw), nil
}

func managedHookParentFromReceipt(journal *pinnedServiceDirectory, intent apkFreshLauncherIntent, plan string, receipt *apkManagedHookReceipt) (apkManagedHookParent, error) {
	var empty apkManagedHookParent
	if intent.HookParent == nil || receipt == nil {
		return empty, errors.New("APK managed hook parent receipt is incomplete")
	}
	if !intent.HookParent.Absent {
		if receipt.CreationSHA256 != "" || receipt.ParentAtPublication != nil {
			return empty, errors.New("APK parent creation would adopt an existing directory")
		}
		return *intent.HookParent, nil
	}
	c, digest, err := readManagedDirectoryCreation(journal, *intent.HookParent, plan, receipt.SubmittedSHA256)
	observed := receipt.ParentAtPublication
	if err != nil || receipt.CreationSHA256 != digest || observed == nil || observed.Device != c.Created.Device || observed.Inode != c.Created.Inode || observed.Mode != c.Created.Mode ||
		int(observed.UID) != os.Geteuid() || int(observed.GID) != os.Getegid() {
		return empty, errors.Join(errors.New("APK receipt lost its private directory creation"), err)
	}
	return c.Created, nil
}

func managedDirectoryHasOtherEntries(dir *pinnedServiceDirectory, allowed string) (bool, error) {
	f, err := dir.root.Open(".")
	if err != nil {
		return false, err
	}
	names, readErr := f.Readdirnames(2)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err := errors.Join(readErr, f.Close()); err != nil {
		return false, err
	}
	for _, name := range names {
		if name != allowed {
			return true, nil
		}
	}
	return false, nil
}

func (s *apkLauncherLifecycleStore) prepareManagedHookParent(intent apkFreshLauncherIntent, plan, submitted string, guard func() error) (*pinnedServiceDirectory, apkManagedHookParent, string, error) {
	var empty apkManagedHookParent
	original := *intent.HookParent
	if !original.Absent {
		dir, id, err := s.openManagedHookParent()
		if err != nil {
			return nil, empty, "", err
		}
		if id != original {
			dir.close()
			return nil, empty, "", errors.New("APK existing hook directory generation changed")
		}
		return dir, id, "", nil
	}
	parent, id, err := s.openManagedDirectory("etc/apk")
	if err != nil {
		return nil, empty, "", err
	}
	defer parent.close()
	id.Absent = true
	if id != original {
		return nil, empty, "", errors.New("ancestor of the originally missing hook directory changed")
	}
	journalInfo, err := s.journal.file.Stat()
	journalID, idErr := apkLauncherIdentity(journalInfo)
	if err != nil || idErr != nil || journalID.Device != original.Device {
		return nil, empty, "", errors.Join(errors.New("APK directory creation requires one filesystem for private custody and publication"), err, idErr)
	}
	if err := checkAPKManagedMounts(s.journal, parent); err != nil {
		return nil, empty, "", err
	}
	c, digest, recordErr := readManagedDirectoryCreation(s.journal, original, plan, submitted)
	if errors.Is(recordErr, os.ErrNotExist) {
		if _, err := parent.root.Lstat("commit_hooks.d"); !errors.Is(err, os.ErrNotExist) {
			return nil, empty, "", errors.Join(errors.New("originally absent shared APK directory was concurrently occupied"), err)
		}
		if _, err := s.journal.root.Lstat(apkParentStage); !errors.Is(err, os.ErrNotExist) {
			return nil, empty, "", errors.Join(errors.New("private APK directory stage has no recorded generation; preserve the exact private stage and review it before retrying"), err)
		}
		if err := guard(); err != nil {
			return nil, empty, "", err
		}
		if err := s.journal.root.Mkdir(apkParentStage, 0700); err != nil {
			return nil, empty, "", err
		}
		stage, err := openExistingPinnedServiceDirectory(filepath.Join(s.journal.file.Name(), apkParentStage))
		if err != nil {
			return nil, empty, "", err
		}
		defer stage.close()
		if err := stage.file.Chmod(0755); err != nil { // #nosec G302 -- [0755] Give the new shared APK hook directory read and search access for all, with owner-only writes.
			return nil, empty, "", err
		}
		if err := errors.Join(stage.sync(), s.journal.sync()); err != nil {
			return nil, empty, "", err
		}
		generated, err := inspectManagedDirectory(stage)
		if err != nil {
			return nil, empty, "", err
		}
		c = apkManagedDirectoryCreation{apkManagedHookSchema, plan, submitted, original, generated}
		raw, err := apkLauncherCanonical(c)
		if err != nil {
			return nil, empty, "", err
		}
		if err := writeAPKManagedHookRecord(s.journal, apkParentCreated, raw); err != nil {
			return nil, empty, "", err
		}
		c, digest, recordErr = readManagedDirectoryCreation(s.journal, original, plan, submitted)
	}
	if recordErr != nil {
		return nil, empty, "", recordErr
	}
	_, privateErr := s.journal.root.Lstat(apkParentStage)
	_, liveErr := parent.root.Lstat("commit_hooks.d")
	if privateErr == nil && errors.Is(liveErr, os.ErrNotExist) {
		stage, err := openExistingPinnedServiceDirectory(filepath.Join(s.journal.file.Name(), apkParentStage))
		if err != nil {
			return nil, empty, "", err
		}
		defer stage.close()
		actual, err := inspectManagedDirectory(stage)
		if err != nil || actual != c.Created {
			return nil, empty, "", errors.Join(errors.New("private APK directory stage lost its generation"), err)
		}
		any, err := managedDirectoryHasOtherEntries(stage, "")
		if err != nil || any {
			return nil, empty, "", errors.Join(errors.New("private APK directory stage has unexpected contents"), err)
		}
		if s.fault != nil {
			if err := s.fault("before-managed-parent-publication"); err != nil {
				return nil, empty, "", err
			}
		}
		if err := guard(); err != nil {
			return nil, empty, "", err
		}
		if err := renameAPKManagedEntry(s.journal, apkParentStage, parent, "commit_hooks.d"); err != nil {
			return nil, empty, "", err
		}
		if s.fault != nil {
			if err := s.fault("after-managed-parent-publication"); err != nil {
				return nil, empty, "", err
			}
		}
	} else if !errors.Is(privateErr, os.ErrNotExist) || liveErr != nil {
		return nil, empty, "", errors.New("created APK directory has missing or competing names")
	}
	if err := errors.Join(parent.sync(), s.journal.sync()); err != nil {
		return nil, empty, "", err
	}
	dir, actual, err := s.openManagedHookParent()
	if err != nil {
		return nil, empty, "", err
	}
	if actual != c.Created {
		dir.close()
		return nil, empty, "", errors.New("public APK hook directory differs from its private generation")
	}
	return dir, actual, digest, nil
}

func (h *apkLauncherLifecycleRemoval) parentDispositionRecord(name string) ([]byte, error) {
	if name != apkParentWithdraw && name != apkParentShared || h.receipt.Hook == nil || !validSHA256(h.receipt.Hook.CreationSHA256) || len(h.retirement) == 0 {
		return nil, errors.New("APK hook parent disposition has no creation and retirement authority")
	}
	return apkLauncherCanonical(struct {
		Name       string `json:"name"`
		Creation   string `json:"creation_sha256"`
		Receipt    string `json:"receipt_sha256"`
		Retirement string `json:"retirement_sha256"`
	}{name, h.receipt.Hook.CreationSHA256, h.reference.ReceiptSHA256, apkTransitionDigest(h.retirement)})
}

func (h *apkLauncherLifecycleRemoval) hasParentDisposition(name string) (bool, error) {
	raw, err := readAPKTransitionBytes(h.journal, name, 2048)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	expected, err := h.parentDispositionRecord(name)
	if err != nil || !bytes.Equal(raw, expected) {
		return false, errors.Join(errors.New("APK managed hook directory disposition changed"), err)
	}
	return true, nil
}
func (h *apkLauncherLifecycleRemoval) recordParentDisposition(name string) error {
	exists, err := h.hasParentDisposition(name)
	if err != nil || exists {
		return err
	}
	raw, err := h.parentDispositionRecord(name)
	if err != nil {
		return err
	}
	return writeAPKManagedHookRecord(h.journal, name, raw)
}

func (h *apkLauncherLifecycleRemoval) locateManagedHookParent(terminal bool) (*pinnedServiceDirectory, bool, error) {
	expected, err := managedHookParentFromReceipt(h.journal, h.intent, h.reference.PlanSHA256, h.receipt.Hook)
	if err != nil {
		return nil, false, err
	}
	dir, observed, err := h.store.openManagedHookParent()
	fail := func(e error) (*pinnedServiceDirectory, bool, error) {
		if dir != nil {
			dir.close()
		}
		return nil, false, e
	}
	if !h.intent.HookParent.Absent {
		if err != nil {
			return fail(err)
		}
		if expected != observed {
			return fail(errors.New("APK shared hook directory changed"))
		}
		return dir, false, nil
	}
	parent, ancestor, ancestorErr := h.store.openManagedDirectory("etc/apk")
	if ancestorErr != nil {
		return fail(ancestorErr)
	}
	parent.close()
	ancestor.Absent = true
	if ancestor != *h.intent.HookParent {
		return fail(errors.New("APK hook directory ancestor changed before retirement"))
	}
	shared, e := h.hasParentDisposition(apkParentShared)
	if e != nil {
		return fail(e)
	}
	retired, e := h.hasParentDisposition(apkParentWithdraw)
	if e != nil {
		return fail(e)
	}
	_, privateErr := h.journal.root.Lstat(apkParentRetired)
	if err == nil {
		if observed != expected || !errors.Is(privateErr, os.ErrNotExist) || terminal && !shared {
			return fail(errors.New("APK hook directory generation or terminal disposition differs"))
		}
		return dir, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !retired || privateErr != nil || shared {
		return fail(errors.Join(errors.New("APK hook directory disappeared without private custody"), err, privateErr))
	}
	held, err := openExistingPinnedServiceDirectory(filepath.Join(h.journal.file.Name(), apkParentRetired))
	if err != nil {
		return fail(err)
	}
	defer held.close()
	id, err := inspectManagedDirectory(held)
	if err != nil || id != expected {
		return fail(errors.Join(errors.New("private retired APK directory generation differs"), err))
	}
	nonempty, err := managedDirectoryHasOtherEntries(held, "")
	if err != nil || nonempty && terminal {
		return fail(errors.Join(errors.New("original APK directory acquired administrator contents; restore it without replacement"), err))
	}
	return nil, true, nil
}

func (h *apkLauncherLifecycleRemoval) attestPrivatelyRetiredHook() error {
	raw, err := h.hookWithdrawal()
	if err != nil {
		return err
	}
	intent, err := readAPKTransitionBytes(h.journal, apkManagedHookRetirement, 4096)
	if err != nil || !bytes.Equal(intent, raw) {
		return errors.Join(errors.New("retired directory lacks the original hook withdrawal"), err)
	}
	moved, err := readAPKTransitionBytes(h.journal, apkManagedMoved, 128)
	if err != nil || string(moved) != apkTransitionDigest(raw)+"\n" {
		return errors.Join(errors.New("retired APK hook directory lacks the observed hook quarantine"), err)
	}
	if _, err := h.journal.root.Lstat(apkManagedQuarantine); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("private hook quarantine still exists"), err)
	}
	return nil
}

func (h *apkLauncherLifecycleRemoval) checkManagedHookNamesAfterWithdrawal(dir *pinnedServiceDirectory) error {
	p, err := h.store.managedHookPublication(h.journal, h.intent, h.reference.PlanSHA256, h.receipt.Native, h.receipt.Hook)
	if err != nil {
		return err
	}
	return h.checkManagedHookNames(dir, p, true)
}

func (h *apkLauncherLifecycleRemoval) noteSharedManagedParent(dir *pinnedServiceDirectory) error {
	if !h.intent.HookParent.Absent {
		return nil
	}
	other, err := managedDirectoryHasOtherEntries(dir, apkManagedHookName)
	if err != nil {
		return err
	}
	_, db, err := apkLauncherReadFile(h.store.ctx, h.store.anchor, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, unix.S_IFREG|0644, true)
	if err != nil {
		return err
	}
	records, err := parseAPKLauncherRegistrations(db)
	if err != nil {
		return err
	}
	if !other && !apkHasSharedDirectoryClaim(records) {
		if _, err := h.journal.root.Lstat(apkManagedHookRetirement); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		info, err := dir.file.Stat()
		id, idErr := apkLauncherIdentity(info)
		if err != nil || idErr != nil {
			return errors.Join(err, idErr)
		}
		if id == *h.receipt.Hook.ParentAtPublication {
			return nil
		}
	}
	return h.recordParentDisposition(apkParentShared)
}

func (h *apkLauncherLifecycleRemoval) retireEmptyManagedParent(dir *pinnedServiceDirectory, barrier apkLauncherEvidence) error {
	if !h.intent.HookParent.Absent {
		return nil
	}
	guard := func() error {
		b, err := h.barrier()
		if err != nil || b != barrier {
			return errors.Join(errors.New("APK directory retirement barrier changed"), err)
		}
		return h.revalidateEvidence()
	}
	if err := guard(); err != nil {
		return err
	}
	if err := h.noteSharedManagedParent(dir); err != nil {
		return err
	}
	shared, err := h.hasParentDisposition(apkParentShared)
	if err != nil || shared {
		return err
	}
	if err := h.recordParentDisposition(apkParentWithdraw); err != nil {
		return err
	}
	parent, ancestor, err := h.store.openManagedDirectory("etc/apk")
	if err != nil {
		return err
	}
	defer parent.close()
	ancestor.Absent = true
	if ancestor != *h.intent.HookParent {
		return errors.New("APK directory retirement ancestor changed")
	}
	if err := guard(); err != nil {
		return err
	}
	if other, err := managedDirectoryHasOtherEntries(dir, ""); err != nil {
		return err
	} else if other {
		return h.recordParentDisposition(apkParentShared)
	}
	if h.store.fault != nil {
		if err := h.store.fault("before-managed-parent-retirement"); err != nil {
			return err
		}
	}
	expected, originErr := managedHookParentFromReceipt(h.journal, h.intent, h.reference.PlanSHA256, h.receipt.Hook)
	before, err := inspectManagedDirectory(dir)
	if err != nil || originErr != nil || before != expected {
		return errors.Join(errors.New("APK original directory changed before its private move"), err, originErr)
	}
	if other, err := managedDirectoryHasOtherEntries(dir, ""); err != nil {
		return err
	} else if other {
		return h.recordParentDisposition(apkParentShared)
	}
	// The empty private directory retains physical custody of the original generation.
	// A substituted or newly shared directory is restored without overwriting anything.
	if err := renameAPKManagedEntry(parent, "commit_hooks.d", h.journal, apkParentRetired); err != nil {
		return err
	}
	if err := errors.Join(parent.sync(), h.journal.sync()); err != nil {
		return err
	}
	private, err := openExistingPinnedServiceDirectory(filepath.Join(h.journal.file.Name(), apkParentRetired))
	if err != nil {
		restore := renameAPKManagedEntry(h.journal, apkParentRetired, parent, "commit_hooks.d")
		return errors.Join(errors.New("APK directory changed type at withdrawal; competing entries were preserved"), err, restore, parent.sync(), h.journal.sync())
	}
	defer private.close()
	id, err := inspectManagedDirectory(private)
	other, readErr := managedDirectoryHasOtherEntries(private, "")
	if err != nil || originErr != nil || readErr != nil || id != expected || other {
		restore := renameAPKManagedEntry(h.journal, apkParentRetired, parent, "commit_hooks.d")
		if restore == nil && err == nil && originErr == nil && readErr == nil && id == expected && other {
			return errors.Join(h.recordParentDisposition(apkParentShared), parent.sync(), h.journal.sync())
		}
		return errors.Join(errors.New("APK directory changed at withdrawal; competing entries were preserved"), restore, err, originErr, readErr, parent.sync(), h.journal.sync())
	}
	if h.store.fault != nil {
		if err := h.store.fault("after-managed-parent-retirement"); err != nil {
			return err
		}
	}
	return h.attestPrivatelyRetiredHook()
}

// A crash may occur after moving the original and before noticing a concurrent
// administrator addition. Restore that same directory exclusively. A competing
// public directory or an unrelated private generation stops the recovery.
func (h *apkLauncherLifecycleRemoval) resumeManagedParentWithdrawal(barrier apkLauncherEvidence) error {
	if err := h.attestPrivatelyRetiredHook(); err != nil {
		return err
	}
	private, err := openExistingPinnedServiceDirectory(filepath.Join(h.journal.file.Name(), apkParentRetired))
	if err != nil {
		return err
	}
	defer private.close()
	actual, err := inspectManagedDirectory(private)
	expected, wantErr := managedHookParentFromReceipt(h.journal, h.intent, h.reference.PlanSHA256, h.receipt.Hook)
	if err != nil || wantErr != nil || actual != expected {
		return errors.Join(errors.New("private retired APK directory changed before recovery"), err, wantErr)
	}
	shared, err := managedDirectoryHasOtherEntries(private, "")
	if err != nil || !shared {
		return err
	}
	parent, ancestor, err := h.store.openManagedDirectory("etc/apk")
	if err != nil {
		return err
	}
	defer parent.close()
	ancestor.Absent = true
	b, barrierErr := h.barrier()
	if ancestor != *h.intent.HookParent || barrierErr != nil || b != barrier {
		return errors.Join(errors.New("original APK directory recovery lacks its ancestor or barrier"), barrierErr)
	}
	if err := h.revalidateEvidence(); err != nil {
		return err
	}
	if err := renameAPKManagedEntry(h.journal, apkParentRetired, parent, "commit_hooks.d"); err != nil {
		return err
	}
	if err := errors.Join(h.journal.sync(), parent.sync()); err != nil {
		return err
	}
	brought, id, err := h.store.openManagedHookParent()
	if err != nil {
		return err
	}
	defer brought.close()
	if id != expected {
		return errors.New("restored APK directory does not have its original generation")
	}
	return h.recordParentDisposition(apkParentShared)
}
