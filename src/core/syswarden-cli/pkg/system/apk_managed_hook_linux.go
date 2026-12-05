//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkManagedHookName = "syswarden-recovery"
const apkManagedHookSchema = "syswarden-apk-managed-recovery-hook/v1"
const apkManagedHookRetirement = "managed-hook-retirement.json"
const apkManagedHookMaxAttempts = 8

type apkManagedFreshAuthority func(context.Context, apkFreshLauncherIntent, apkLauncherNativeRecord) (string, error)

type apkManagedClosureReader func(*pinnedServiceDirectory, string, *apkManagedInstallWitness, apkLauncherNativeRecord, string) error

func (s *apkLauncherLifecycleStore) readManagedClosure(journal *pinnedServiceDirectory, plan string, intent apkFreshLauncherIntent, native apkLauncherNativeRecord, submitted string) error {
	reader := s.verifyManagedClosure
	if reader == nil {
		reader = validateAPKManagedInstallRecord
	}
	return reader(journal, plan, intent.ManagedInstall, native, submitted)
}

type apkManagedHookParent struct {
	Absent bool         `json:"absent,omitempty"`
	Device uint64       `json:"device"`
	Inode  uint64       `json:"inode"`
	Mode   uint32       `json:"mode"`
	Birth  apkGateBirth `json:"birth"`
}

type apkManagedHookAttempt struct {
	SubmittedSHA256 string                  `json:"submission_attestation_sha256"`
	Schema          string                  `json:"schema"`
	IntentSHA256    string                  `json:"intent_sha256"`
	Native          apkLauncherNativeRecord `json:"native"`
	PreviousSHA256  string                  `json:"previous_sha256,omitempty"`
	Stage           apkGatePublication      `json:"stage"`
}

type apkManagedHookReceipt struct {
	CreationSHA256      string                 `json:"parent_creation_sha256,omitempty"`
	ParentAtPublication *apkTransitionIdentity `json:"parent_at_publication,omitempty"`
	SubmittedSHA256     string                 `json:"submission_attestation_sha256"`
	Attempts            int                    `json:"attempts"`
	AttemptSHA256       string                 `json:"attempt_sha256"`
	Linked              apkTransitionHostEntry `json:"linked"`
}

func apkManagedHookAttemptName(index int) string {
	return fmt.Sprintf("managed-hook-attempt-%d.json", index)
}

func refuseAPKManagedHookClaim(records map[string]apkLauncherRegistration) error {
	for _, record := range records {
		if _, owned := record.entries[apkRecoveryHookInstalledPath]; owned {
			return errors.New("APK managed recovery hook path has a package owner")
		}
	}
	return nil
}

func (s *apkLauncherLifecycleStore) openManagedHookParent() (*pinnedServiceDirectory, apkManagedHookParent, error) {
	return s.openManagedDirectory(apkTransitionGateDirectory)
}

func (s *apkLauncherLifecycleStore) openManagedDirectory(path string) (*pinnedServiceDirectory, apkManagedHookParent, error) {
	var empty apkManagedHookParent
	for _, path := range []string{"etc", "etc/apk"} {
		if err := s.pin(path); err != nil {
			return nil, empty, err
		}
	}
	dir, err := openExistingPinnedServiceDirectory(filepath.Join(s.host, path))
	if err != nil {
		return nil, empty, err
	}
	info, err := dir.file.Stat()
	id, identityErr := apkLauncherIdentity(info)
	birth, birthErr := apkGateBirthOf(dir.file)
	if err := errors.Join(err, identityErr, birthErr, verifyAPKPublicationParent(dir, id), s.check()); err != nil {
		dir.close()
		return nil, empty, err
	}
	return dir, apkManagedHookParent{Device: id.Device, Inode: id.Inode, Mode: id.Mode, Birth: birth}, nil
}

// Publish a complete, exclusive private record before using it to authorize a rename.
func writeAPKManagedHookRecord(dir *pinnedServiceDirectory, name string, data []byte) (result error) {
	fd, err := unix.Openat(dir.fd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "apk-managed-hook-intent")
	defer func() { result = errors.Join(result, f.Close()) }()
	if n, err := f.Write(data); err != nil || n != len(data) {
		return errors.Join(err, io.ErrShortWrite)
	}
	if err := errors.Join(f.Chmod(0600), f.Sync()); err != nil {
		return err
	}
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), dir.fd, name, unix.AT_SYMLINK_FOLLOW); err != nil {
		return err
	}
	return dir.sync()
}

func readAPKManagedHookAttempt(journal *pinnedServiceDirectory, index int, previous, plan, submitted string, native apkLauncherNativeRecord, parent apkManagedHookParent) (apkManagedHookAttempt, string, error) {
	var a apkManagedHookAttempt
	raw, err := readAPKTransitionBytes(journal, apkManagedHookAttemptName(index), 16384)
	if err != nil {
		return a, "", err
	}
	if decodeAPKTransitionJSON(raw, &a) != nil || a.Schema != apkManagedHookSchema || a.IntentSHA256 != plan || a.Native != native || a.PreviousSHA256 != previous || !validSHA256(submitted) || a.SubmittedSHA256 != submitted {
		return a, "", errors.New("APK recovery hook attempt has a different transaction")
	}
	p := a.Stage
	id := p.Anonymous.Identity
	if p.Name != apkManagedHookName || p.Anonymous.Path != p.Name || p.Anonymous.Absent || p.Anonymous.LinkTarget != "" ||
		string(p.Anonymous.Content) != apkRecoveryHookSource || p.Parent.Device != parent.Device || p.Parent.Inode != parent.Inode || p.Parent.Mode != parent.Mode ||
		int64(p.Parent.UID) != int64(os.Geteuid()) || int64(p.Parent.GID) != int64(os.Getegid()) ||
		id.Links != 0 || id.Mode != syscall.S_IFREG|0755 || id.Device != p.Parent.Device || id.Inode == 0 || id.Size != int64(len(apkRecoveryHookSource)) ||
		int64(id.UID) != int64(os.Geteuid()) || int64(id.GID) != int64(os.Getegid()) || p.Birth.Seconds <= 0 || p.Birth.Nanoseconds >= 1e9 {
		return a, "", errors.New("APK recovery hook attempt lacks exact anonymous creation evidence")
	}
	return a, apkTransitionDigest(raw), nil
}

func (s *apkLauncherLifecycleStore) publishManagedRecoveryHook(intent apkFreshLauncherIntent, plan string, native apkLauncherNativeRecord, registrations map[string]apkLauncherRegistration) (_ *apkManagedHookReceipt, result error) {
	if !apkPayloadUsesManagedHook(intent.Payload) && intent.HookParent == nil {
		return nil, nil
	}
	if !apkPayloadUsesManagedHook(intent.Payload) || intent.HookParent == nil {
		return nil, errors.New("APK fresh recovery hook profile differs from intent")
	}
	if err := refuseAPKManagedHookClaim(registrations); err != nil {
		return nil, err
	}
	if s.authorizeManagedFresh == nil || intent.ManagedInstall == nil {
		return nil, errors.New("APK managed hook publication requires authenticated native submission custody")
	}
	submitted, err := s.authorizeManagedFresh(s.ctx, intent, native)
	if err != nil || !validSHA256(submitted) {
		return nil, errors.Join(errors.New("APK managed hook lacks an authenticated native submission"), err)
	}
	guard := func() error {
		if err := s.check(); err != nil {
			return err
		}
		files, err := captureAPKLauncherPayload(s.ctx, s.anchor)
		if err != nil || !reflect.DeepEqual(files, intent.Payload) {
			return errors.Join(errors.New("APK managed hook source no longer matches enrolled payload"), err)
		}
		_, raw, err := apkLauncherReadFile(s.ctx, s.anchor, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
		if err != nil {
			return err
		}
		records, err := parseAPKLauncherRegistrations(raw)
		if err != nil {
			return err
		}
		actual, err := attestAPKLauncherCommittedRegistration(records, files)
		if err != nil || actual != native {
			return errors.Join(errors.New("APK managed hook registration changed"), err)
		}
		if err := refuseAPKManagedHookClaim(records); err != nil {
			return err
		}
		if intent.HookParent.Absent && apkHasSharedDirectoryClaim(records) {
			return errors.New("another APK registration acquired the originally absent hook directory")
		}
		again, err := s.authorizeManagedFresh(s.ctx, intent, actual)
		if err != nil || again != submitted {
			return errors.Join(errors.New("APK managed hook native submission authority changed"), err)
		}
		return s.readManagedClosure(s.journal, plan, intent, actual, submitted)
	}
	if err := guard(); err != nil {
		return nil, err
	}
	dir, parent, creation, err := s.prepareManagedHookParent(intent, plan, submitted, guard)
	if err != nil {
		return nil, err
	}
	defer dir.close()
	return s.linkManagedRecoveryHook(dir, parent, creation, plan, submitted, native, guard)
}

// linkManagedRecoveryHook publishes a single authenticated hook under an
// independently supplied transaction guard. The original directory has already
// been pinned by its caller. The private evidence is retained for withdrawal.
func (s *apkLauncherLifecycleStore) linkManagedRecoveryHook(dir *pinnedServiceDirectory, parent apkManagedHookParent, creation, plan, submitted string, native apkLauncherNativeRecord, guard func() error) (_ *apkManagedHookReceipt, result error) {
	if err := guard(); err != nil {
		return nil, err
	}
	info, err := s.journal.file.Stat()
	journalID, idErr := apkLauncherIdentity(info)
	if err != nil || idErr != nil || journalID.Device != parent.Device {
		return nil, errors.Join(errors.New("APK managed hook staging requires a private journal on the hook filesystem"), err, idErr)
	}
	if err := checkAPKManagedMounts(s.journal, dir); err != nil {
		return nil, err
	}
	previous := ""
	for index := 1; index <= apkManagedHookMaxAttempts; index++ {
		a, digest, err := readAPKManagedHookAttempt(s.journal, index, previous, plan, submitted, native, parent)
		if errors.Is(err, os.ErrNotExist) {
			for _, name := range []string{apkManagedStaged, apkManagedArmed} {
				if _, err := s.journal.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					return nil, errors.Join(errors.New("APK recovery hook has an unbound private stage"), err)
				}
			}
			stage, err := stageAPKAnonymousGate(s.ctx, dir, apkManagedHookName, []byte(apkRecoveryHookSource), 0755)
			if err != nil {
				return nil, err
			}
			defer func() { result = errors.Join(result, stage.Close()) }()
			a = apkManagedHookAttempt{submitted, apkManagedHookSchema, plan, native, previous, stage.publication}
			raw, err := apkLauncherCanonical(a)
			if err != nil {
				return nil, err
			}
			if err := writeAPKManagedHookRecord(s.journal, apkManagedHookAttemptName(index), raw); err != nil {
				return nil, err
			}
			recorded, hash, err := readAPKManagedHookAttempt(s.journal, index, previous, plan, submitted, native, parent)
			if err != nil || !reflect.DeepEqual(recorded, a) {
				return nil, errors.Join(errors.New("APK managed hook attempt changed before staging"), err)
			}
			digest = hash
			if s.fault != nil {
				if err := s.fault("before-managed-hook-private-link"); err != nil {
					return nil, err
				}
			}
			// The executable first receives a single private name. Its subsequent
			// exclusive rename distinguishes an interrupted move from an unrelated absence.
			if err := checkAPKManagedMounts(s.journal, dir); err != nil {
				return nil, err
			}
			if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", stage.file.Fd()), s.journal.fd, apkManagedStaged, unix.AT_SYMLINK_FOLLOW); err != nil {
				return nil, err
			}
			if err := s.journal.sync(); err != nil {
				return nil, err
			}
			if s.fault != nil {
				if err := s.fault("after-managed-hook-private-link"); err != nil {
					return nil, err
				}
			}
		} else if err != nil {
			return nil, err
		} else if index < apkManagedHookMaxAttempts {
			if _, err := s.journal.root.Lstat(apkManagedHookAttemptName(index + 1)); err == nil {
				previous = digest
				continue
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		armed, err := readAPKTransitionBytes(s.journal, apkManagedArmed, 128)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil && string(armed) != digest+"\n" {
			return nil, errors.New("APK recovery hook arm record changed")
		}
		_, stagedErr := s.journal.root.Lstat(apkManagedStaged)
		_, liveErr := dir.root.Lstat(apkManagedHookName)
		if errors.Is(stagedErr, os.ErrNotExist) && errors.Is(liveErr, os.ErrNotExist) && errors.Is(err, os.ErrNotExist) {
			// Only an armed private stage can reach the public name.
			previous = digest
			continue
		}
		if stagedErr == nil && errors.Is(liveErr, os.ErrNotExist) {
			if err := attestMovedAPKManagedHook(s.journal, apkManagedStaged, a.Stage); err != nil {
				return nil, err
			}
			if len(armed) == 0 {
				if err := writeAPKManagedHookRecord(s.journal, apkManagedArmed, []byte(digest+"\n")); err != nil {
					return nil, err
				}
			}
			if s.fault != nil {
				if err = s.fault("before-managed-hook-link"); err != nil {
					return nil, err
				}
			}
			if err := guard(); err != nil {
				return nil, err
			}
			if err := attestMovedAPKManagedHook(s.journal, apkManagedStaged, a.Stage); err != nil {
				return nil, err
			}
			if err := verifyAPKPublicationParent(dir, a.Stage.Parent); err != nil {
				return nil, err
			}
			if err := renameAPKManagedEntry(s.journal, apkManagedStaged, dir, apkManagedHookName); err != nil {
				return nil, err
			}
			if s.fault != nil {
				if err = s.fault("after-managed-hook-link"); err != nil {
					return nil, err
				}
			}
		} else if !errors.Is(stagedErr, os.ErrNotExist) || liveErr != nil || len(armed) == 0 {
			return nil, errors.New("APK recovery hook public and private names do not identify a unique interrupted publication")
		}
		if err := errors.Join(dir.sync(), s.journal.sync()); err != nil {
			return nil, err
		}
		linked, err := readAPKPublishedGate(dir, a.Stage, 0755)
		if err != nil {
			return nil, err
		}
		receipt := &apkManagedHookReceipt{CreationSHA256: creation, SubmittedSHA256: submitted, Attempts: index, AttemptSHA256: digest, Linked: linked}
		if creation != "" {
			info, err := dir.file.Stat()
			id, e := apkLauncherIdentity(info)
			if err != nil || e != nil {
				return nil, errors.Join(err, e)
			}
			receipt.ParentAtPublication = &id
		}
		return receipt, nil
	}
	return nil, errors.New("APK fresh recovery hook exhausted its bounded publication attempts")
}

const apkManagedStaged = "managed-hook-stage"
const apkManagedArmed = "managed-hook-armed"

func attestMovedAPKManagedHook(directory *pinnedServiceDirectory, name string, p apkGatePublication) (result error) {
	actual, err := readAPKNativeHookMode(directory.root, name, 0755)
	if err != nil {
		return err
	}
	f, err := directory.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	info, err := f.Stat()
	id, idErr := apkLauncherIdentity(info)
	birth, birthErr := apkGateBirthOf(f)
	actual.Path = apkManagedHookName
	if err != nil || idErr != nil || birthErr != nil || id != actual.Identity || !matchAPKGatePublication(actual, birth, p) {
		return errors.Join(errors.New("APK moved recovery hook generation changed"), err, idErr, birthErr)
	}
	return nil
}

func (s *apkLauncherLifecycleStore) managedHookPublication(journal *pinnedServiceDirectory, intent apkFreshLauncherIntent, plan string, native apkLauncherNativeRecord, receipt *apkManagedHookReceipt) (apkGatePublication, error) {
	if intent.HookParent == nil || receipt == nil || receipt.Attempts < 1 || receipt.Attempts > apkManagedHookMaxAttempts {
		return apkGatePublication{}, errors.New("APK managed hook creation receipt is incomplete")
	}
	if err := s.readManagedClosure(journal, plan, intent, native, receipt.SubmittedSHA256); err != nil {
		return apkGatePublication{}, err
	}
	original, err := managedHookParentFromReceipt(journal, intent, plan, receipt)
	if err != nil {
		return apkGatePublication{}, err
	}
	return readManagedHookPublication(journal, original, plan, native, receipt)
}

func readManagedHookPublication(journal *pinnedServiceDirectory, original apkManagedHookParent, plan string, native apkLauncherNativeRecord, receipt *apkManagedHookReceipt) (apkGatePublication, error) {
	if receipt == nil || receipt.Attempts < 1 || receipt.Attempts > apkManagedHookMaxAttempts {
		return apkGatePublication{}, errors.New("APK managed hook publication lacks a bounded attempt")
	}
	var a apkManagedHookAttempt
	var err error
	previous := ""
	for index := 1; index <= receipt.Attempts; index++ {
		a, previous, err = readAPKManagedHookAttempt(journal, index, previous, plan, receipt.SubmittedSHA256, native, original)
		if err != nil {
			return apkGatePublication{}, err
		}
	}
	armed, err := readAPKTransitionBytes(journal, apkManagedArmed, 128)
	if err != nil || string(armed) != previous+"\n" {
		return apkGatePublication{}, errors.Join(errors.New("APK managed hook arm record differs from its receipt"), err)
	}
	if _, err := journal.root.Lstat(apkManagedStaged); !errors.Is(err, os.ErrNotExist) {
		return apkGatePublication{}, errors.Join(errors.New("APK private hook stage remains after publication"), err)
	}
	if previous != receipt.AttemptSHA256 || !matchAPKGatePublication(receipt.Linked, a.Stage.Birth, a.Stage) {
		return apkGatePublication{}, errors.New("APK recovery hook receipt differs from its original creation")
	}
	return a.Stage, nil
}

func (s *apkLauncherLifecycleStore) checkPublishedManagedHook(intent apkFreshLauncherIntent, plan string, native apkLauncherNativeRecord, receipt *apkManagedHookReceipt) error {
	p, err := s.managedHookPublication(s.journal, intent, plan, native, receipt)
	if err != nil {
		return err
	}
	dir, parent, err := s.openManagedHookParent()
	if err != nil {
		return err
	}
	defer dir.close()
	expected, err := managedHookParentFromReceipt(s.journal, intent, plan, receipt)
	if err != nil {
		return err
	}
	if parent != expected {
		return errors.New("APK recovery hook parent generation changed")
	}
	actual, err := readAPKPublishedGate(dir, p, 0755)
	if err != nil || !reflect.DeepEqual(actual, receipt.Linked) {
		return errors.Join(errors.New("APK published recovery hook differs from its receipt"), err)
	}
	if s.authorizeManagedFresh == nil {
		return errors.New("APK managed hook publication lost its native authority")
	}
	digest, err := s.authorizeManagedFresh(s.ctx, intent, native)
	if err != nil || digest != receipt.SubmittedSHA256 {
		return errors.Join(errors.New("APK managed hook publication submission differs"), err)
	}
	return nil
}

func (h *apkLauncherLifecycleRemoval) checkManagedRecoveryHook(terminal bool) error {
	if !apkPayloadUsesManagedHook(h.intent.Payload) && h.receipt.Hook == nil && h.intent.HookParent == nil {
		return nil
	}
	if !apkPayloadUsesManagedHook(h.intent.Payload) || h.receipt.Hook == nil || h.intent.HookParent == nil {
		return errors.New("APK managed hook lifecycle receipt is incomplete")
	}
	_, database, err := apkLauncherReadFile(h.store.ctx, h.store.anchor, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
	if err != nil {
		return err
	}
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return err
	}
	if err := refuseAPKManagedHookClaim(records); err != nil {
		return err
	}
	productPresent := false
	for name := range records {
		if validNativeProductPackageName(name) {
			productPresent = true
			current, err := attestAPKLauncherCommittedRegistration(records, h.intent.Payload)
			if err != nil || current != h.receipt.Native {
				return errors.Join(errors.New("APK managed hook registration no longer matches its enrolled generation"), err)
			}
			break
		}
	}
	if !productPresent && len(h.retirement) == 0 {
		return errors.New("APK managed hook source registration is absent before retirement")
	}
	p, err := h.store.managedHookPublication(h.journal, h.intent, h.reference.PlanSHA256, h.receipt.Native, h.receipt.Hook)
	if err != nil {
		return err
	}
	dir, retired, err := h.locateManagedHookParent(terminal)
	if err != nil {
		return err
	}
	if retired {
		return h.attestPrivatelyRetiredHook()
	}
	defer dir.close()
	return h.checkManagedHookNames(dir, p, terminal)
}

const apkManagedQuarantine = "managed-hook-quarantine"
const apkManagedMoved = "managed-hook-quarantined"

type apkManagedHookWithdrawal struct {
	Schema           string `json:"schema"`
	ReceiptSHA256    string `json:"receipt_sha256"`
	RetirementSHA256 string `json:"retirement_sha256"`
}

func (h *apkLauncherLifecycleRemoval) hookWithdrawal() ([]byte, error) {
	if len(h.retirement) == 0 {
		return nil, errors.New("APK managed hook withdrawal has no retirement barrier")
	}
	return apkLauncherCanonical(apkManagedHookWithdrawal{apkManagedHookSchema, h.reference.ReceiptSHA256, apkTransitionDigest(h.retirement)})
}

func (h *apkLauncherLifecycleRemoval) checkManagedHookNames(dir *pinnedServiceDirectory, p apkGatePublication, terminal bool) error {
	return checkAPKManagedWithdrawalState(dir, h.journal, p, h.receipt.Hook.Linked, h.hookWithdrawal, terminal)
}

func checkAPKManagedWithdrawalState(dir, journal *pinnedServiceDirectory, p apkGatePublication, linked apkTransitionHostEntry, expectedWithdrawal func() ([]byte, error), terminal bool) error {
	intent, intentErr := readAPKTransitionBytes(journal, apkManagedHookRetirement, 4096)
	moved, movedErr := readAPKTransitionBytes(journal, apkManagedMoved, 128)
	if intentErr != nil && !errors.Is(intentErr, os.ErrNotExist) {
		return intentErr
	}
	if movedErr != nil && !errors.Is(movedErr, os.ErrNotExist) {
		return movedErr
	}
	authorized := intentErr == nil
	observed := movedErr == nil
	if authorized {
		expected, err := expectedWithdrawal()
		if err != nil || !bytes.Equal(intent, expected) {
			return errors.Join(errors.New("APK managed hook withdrawal belongs to another retirement"), err)
		}
	}
	if observed && (!authorized || string(moved) != apkTransitionDigest(intent)+"\n") {
		return errors.New("APK managed hook quarantine receipt differs from its withdrawal")
	}
	_, liveErr := dir.root.Lstat(apkManagedHookName)
	_, privateErr := journal.root.Lstat(apkManagedQuarantine)
	if liveErr != nil && !errors.Is(liveErr, os.ErrNotExist) {
		return liveErr
	}
	if privateErr != nil && !errors.Is(privateErr, os.ErrNotExist) {
		return privateErr
	}
	switch {
	case liveErr == nil && privateErr != nil && !observed && !terminal:
		current, err := readAPKPublishedGate(dir, p, 0755)
		if err != nil || !reflect.DeepEqual(current, linked) {
			return errors.Join(errors.New("APK recovery hook original changed"), err)
		}
		return nil
	case liveErr != nil && privateErr == nil && authorized && !terminal:
		return attestMovedAPKManagedHook(journal, apkManagedQuarantine, p)
	case liveErr != nil && privateErr != nil && observed:
		return nil
	default:
		return errors.New("APK managed hook withdrawal has missing or competing objects; preserve both names")
	}
}

func (h *apkLauncherLifecycleRemoval) retireManagedRecoveryHook(barrier apkLauncherEvidence) error {
	if h.receipt.Hook == nil {
		return nil
	}
	guard := func() error {
		if err := h.revalidateEvidence(); err != nil {
			return err
		}
		now, err := h.barrier()
		if err != nil || now != barrier {
			return errors.Join(errors.New("APK managed hook removal barrier changed"), err)
		}
		return h.checkManagedRecoveryHook(false)
	}
	if err := guard(); err != nil {
		return err
	}
	dir, alreadyRetired, err := h.locateManagedHookParent(false)
	if err != nil {
		return err
	}
	if alreadyRetired {
		return h.resumeManagedParentWithdrawal(barrier)
	}
	defer dir.close()
	if err := h.noteSharedManagedParent(dir); err != nil {
		return err
	}
	raw, err := h.hookWithdrawal()
	if err != nil {
		return err
	}
	proof := func() (apkGatePublication, error) {
		return h.store.managedHookPublication(h.journal, h.intent, h.reference.PlanSHA256, h.receipt.Native, h.receipt.Hook)
	}
	if err := withdrawAPKManagedHookLeaf(dir, h.journal, raw, guard, proof, h.store.fault); err != nil {
		return err
	}
	if err := h.checkManagedHookNamesAfterWithdrawal(dir); err != nil {
		return err
	}
	return h.retireEmptyManagedParent(dir, barrier)
}

func withdrawAPKManagedHookLeaf(dir, journal *pinnedServiceDirectory, raw []byte, guard func() error, proof func() (apkGatePublication, error), fault func(string) error) error {
	if err := guard(); err != nil {
		return err
	}
	if _, err := journal.root.Lstat(apkManagedHookRetirement); errors.Is(err, os.ErrNotExist) {
		if err := writeAPKManagedHookRecord(journal, apkManagedHookRetirement, raw); err != nil {
			return err
		}
		if fault != nil {
			if err := fault("after-managed-hook-withdrawal-intent"); err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if _, err := dir.root.Lstat(apkManagedHookName); err == nil {
		if err := renameAPKManagedEntry(dir, apkManagedHookName, journal, apkManagedQuarantine); err != nil {
			return err
		}
		if err := errors.Join(dir.sync(), journal.sync()); err != nil {
			return err
		}
		publication, err := proof()
		if err != nil {
			return err
		}
		if err := attestMovedAPKManagedHook(journal, apkManagedQuarantine, publication); err != nil {
			restore := renameAPKManagedEntry(journal, apkManagedQuarantine, dir, apkManagedHookName)
			return errors.Join(errors.New("APK hook changed during withdrawal; preserve original and competing names"), err, restore, dir.sync(), journal.sync())
		}
		if fault != nil {
			if err := fault("after-managed-hook-quarantine"); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if _, err := journal.root.Lstat(apkManagedQuarantine); err == nil {
		if err := errors.Join(dir.sync(), journal.sync()); err != nil {
			return err
		}
		if _, err := journal.root.Lstat(apkManagedMoved); errors.Is(err, os.ErrNotExist) {
			if err := writeAPKManagedHookRecord(journal, apkManagedMoved, []byte(apkTransitionDigest(raw)+"\n")); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := unix.Unlinkat(journal.fd, apkManagedQuarantine, 0); err != nil {
			return err
		}
		if err := journal.sync(); err != nil {
			return err
		}
		if fault != nil {
			if err := fault("after-managed-hook-private-unlink"); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return guard()
}
