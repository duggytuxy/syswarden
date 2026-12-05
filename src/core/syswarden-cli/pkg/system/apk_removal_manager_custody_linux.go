//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalManagerCustodySchema = "syswarden-apk-removal-openrc-manager-custody/v1"

// This is prospective evidence of one live process's manager mutexes. It is
// not a journal schema extension, consumer fence, recovery permit or persistent
// start fence. No reader may reconstruct a live owner from these bytes.
type apkRemovalManagerCustodyRecord struct {
	Schema                  string                         `json:"schema"`
	PlanSHA256              string                         `json:"plan_sha256"`
	DormantSHA256           string                         `json:"dormant_sha256"`
	EngineSHA256            string                         `json:"engine_sha256"`
	BootID                  string                         `json:"boot_id"`
	Process                 apkNativeProcess               `json:"process"`
	Mutexes                 []apkRemovalManagerMutexRecord `json:"mutexes"`
	ConsumerExclusion       bool                           `json:"consumer_exclusion"`
	RecoveryAuthorized      bool                           `json:"recovery_authorized"`
	RestoredOriginalAbsence bool                           `json:"restored_original_absence"`
	CleanupRequired         bool                           `json:"cleanup_required"`
}

type apkRemovalManagerMutexRecord struct {
	Path         string                 `json:"path"`
	Original     apkRemovalDormantInput `json:"original"`
	Held         apkTransitionIdentity  `json:"held"`
	Parent       apkTransitionIdentity  `json:"parent"`
	MountID      uint64                 `json:"mount_id"`
	FDInfoSHA256 string                 `json:"fdinfo_sha256"`
}

type apkRemovalManagerMutex struct {
	file *os.File
	view apkRemovalManagerMutexRecord
}

// Acquisition is only for an intact prospective original. Recovery after a
// process exits needs a separate reviewed lease and cleanup contract. Existing
// names are never adopted. Close releases OFDs but never unlinks names, so an
// administrator replacement cannot be removed by check-then-unlink cleanup.
type apkRemovalManagerCustody struct {
	mu              sync.Mutex
	host            string
	root, directory *os.Root
	parent          *os.File
	original        []apkRemovalDormantInput
	record          apkRemovalManagerCustodyRecord
	mutexes         []apkRemovalManagerMutex
	receipts        *apkRemovalManagerReceiptStore
	closed, failed  bool
}

func acquireAPKRemovalManagerCustody(ctx context.Context, host string, record apkRemovalKeeperJournalRecord, witness *apkRemovalDormantServices, original *apkRemovalHostEvidence) (_ *apkRemovalManagerCustody, result error) {
	return acquireAPKRemovalManagerCustodyRetained(ctx, host, record, witness, original, "", nil)
}

// The retained path adds prospective durable accounting. It does not widen the
// ordinary owner's exclusion scope or any keeper schema's recovery authority.
func acquireAPKRemovalManagerCustodyRetained(ctx context.Context, host string, record apkRemovalKeeperJournalRecord, witness *apkRemovalDormantServices, original *apkRemovalHostEvidence, receiptPath string, candidate []byte) (_ *apkRemovalManagerCustody, result error) {
	if (receiptPath == "") != (len(candidate) == 0) {
		return nil, errors.New("APK manager retained acquisition requires both exact candidate and private receipt path")
	}
	if receiptPath != "" {
		exact, err := apkExecutionJSON(record)
		if err != nil || !bytes.Equal(exact, candidate) {
			return nil, errors.Join(errors.New("APK manager retained acquisition candidate bytes differ"), err)
		}
	}
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || record.Schema != apkRemovalKeeperDormantJournalSchema {
		return nil, errors.New("APK manager custody requires exact prospective v5 evidence")
	}
	if err := validateAPKRemovalDormantServices(witness, record, original); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(witness)
	if err != nil || apkTransitionDigest(raw) != record.OriginalDormantServicesSHA256 {
		return nil, errors.Join(errors.New("APK manager custody original witness differs"), err)
	}
	current, err := captureAPKRemovalHostAttributes(ctx, host)
	if err != nil || !reflect.DeepEqual(current, original) {
		return nil, errors.Join(errors.New("APK manager custody requires the intact original host"), err)
	}
	raw, err = apkExecutionJSON(original)
	if err != nil || apkTransitionDigest(raw) != record.OriginalHostSHA256 {
		return nil, errors.Join(errors.New("APK manager custody original host digest differs"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != record.Plan.Original.BootID {
		return nil, errors.Join(errors.New("APK manager custody requires the original kernel boot"), err)
	}
	process, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	owner := &apkRemovalManagerCustody{host: host, original: slices.Clone(witness.Inputs), record: apkRemovalManagerCustodyRecord{Schema: apkRemovalManagerCustodySchema, PlanSHA256: witness.PlanSHA256, DormantSHA256: record.OriginalDormantServicesSHA256, BootID: boot, Process: process, Mutexes: []apkRemovalManagerMutexRecord{}}}
	// A non-nil owner is returned even on partial failure so callers can retain
	// its exact created-name debt. Failed acquisition never deletes a name.
	defer func() {
		if result != nil {
			owner.failed = true
			result = errors.Join(result, owner.Close())
		}
	}()
	owner.root, err = os.OpenRoot(host)
	if err != nil {
		return owner, err
	}
	reader, err := owner.reader()
	if err != nil {
		return owner, err
	}
	owner.directory, err = reader.directory(openRCWireGuardMutexDirectory)
	if err != nil {
		return owner, err
	}
	owner.parent, err = owner.directory.Open(".")
	if err != nil {
		return owner, err
	}
	owner.record.EngineSHA256, err = owner.engineDigest()
	if err != nil {
		return owner, err
	}
	if err := owner.checkOriginalInputs(ctx, false); err != nil {
		return owner, err
	}
	if receiptPath != "" {
		owner.receipts, err = newAPKRemovalManagerReceiptStore(ctx, receiptPath, host, candidate, owner)
		if err != nil {
			return owner, err
		}
		if err := owner.checkOriginalInputs(ctx, false); err != nil {
			return owner, err
		}
	}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		name := openRCWireGuardMutexDirectory + "/" + service
		var absent apkRemovalDormantInput
		for _, input := range owner.original {
			if input.Path == name {
				absent = input
			}
		}
		if absent.Path != name || absent.Kind != "absent" {
			return owner, errors.New("APK manager mutex lacks exact original absence")
		}
		file, err := owner.directory.OpenFile(service, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		if err != nil {
			return owner, err
		}
		entry := apkRemovalManagerMutex{file: file, view: apkRemovalManagerMutexRecord{Path: name, Original: absent}}
		owner.mutexes = append(owner.mutexes, entry)
		owner.record.CleanupRequired = true
		index := len(owner.mutexes) - 1
		info, err := file.Stat()
		if err != nil {
			return owner, err
		}
		owner.mutexes[index].view.Held = apkRemovalHostIdentity(info)
		parent, err := owner.parent.Stat()
		if err != nil {
			return owner, err
		}
		owner.mutexes[index].view.Parent = apkRemovalHostIdentity(parent)
		owner.mutexes[index].view.MountID, err = openRCWireGuardMutexMount(file)
		if err != nil {
			return owner, err
		}
		if owner.receipts != nil {
			if err := errors.Join(file.Sync(), owner.parent.Sync()); err != nil {
				return owner, err
			}
			if err := owner.receipts.recordCreated(ctx, owner, index); err != nil {
				return owner, err
			}
		}
		// The qualified engine uses a per-service whole-file exclusive flock.
		// Never infer exclusion from an empty marker or remembered boolean.
		if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return owner, errors.Join(errors.New("APK manager mutex is busy"), err)
		}
		if err := errors.Join(file.Sync(), owner.parent.Sync()); err != nil {
			return owner, err
		}
		proof, err := owner.checkMutex(ctx, index)
		if err != nil {
			return owner, err
		}
		owner.mutexes[index].view.FDInfoSHA256 = proof
		if owner.receipts != nil {
			if err := owner.receipts.recordAcquired(ctx, owner, index); err != nil {
				return owner, err
			}
		}
	}
	if err := owner.Revalidate(ctx); err != nil {
		return owner, err
	}
	return owner, nil
}

func (owner *apkRemovalManagerCustody) reader() (*nativeOpenRCRead, error) {
	observer, err := apkRemovalOpenRCObserver(owner.host)
	if err != nil {
		return nil, err
	}
	return &nativeOpenRCRead{host: observer, root: owner.root, proofs: map[string]nativeOpenRCProof{}}, nil
}

// Bind the exact qualified OpenRC package record and the actual selected engine
// files. Unrelated APK package records are not promoted into engine authority.
func (owner *apkRemovalManagerCustody) engineDigest() (string, error) {
	reader, err := owner.reader()
	if err != nil {
		return "", err
	}
	return observeAPKRemovalManagerEngine(reader)
}

// This bounded read-only observation grants no manager custody.
func observeAPKRemovalManagerEngine(reader *nativeOpenRCRead) (string, error) {
	database, err := reader.file("lib/apk/db/installed", maximumAPKInstalledDatabaseSize)
	if err != nil {
		return "", err
	}
	if err := attestOpenRCPolicyEngine(reader, database); err != nil {
		return "", err
	}
	var packageRecord string
	for _, candidate := range strings.Split(string(database), "\n\n") {
		for _, line := range strings.Split(candidate, "\n") {
			if line == "P:openrc" {
				packageRecord = candidate
			}
		}
	}
	if packageRecord == "" {
		return "", errors.New("APK manager engine package is absent")
	}
	delete(reader.proofs, "lib/apk/db/installed")
	digest, err := openRCPolicyProofDigest(reader.proofs)
	if err != nil {
		return "", err
	}
	raw, err := apkExecutionJSON(struct{ Package, Inputs string }{packageRecord, digest})
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

func (owner *apkRemovalManagerCustody) checkMutex(ctx context.Context, index int) (_ string, result error) {
	entry := owner.mutexes[index]
	view := entry.view
	reader, err := owner.reader()
	if err != nil {
		return "", err
	}
	directory, err := reader.directory(openRCWireGuardMutexDirectory)
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	namedAnchor, err := directory.Open(".")
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, namedAnchor.Close()) }()
	namedMount, err := openRCWireGuardMutexMount(namedAnchor)
	heldMount, heldMountErr := openRCWireGuardMutexMount(owner.parent)
	if err != nil || heldMountErr != nil || namedMount != view.MountID || heldMount != view.MountID {
		return "", errors.Join(errors.New("APK manager mutex parent mount changed"), err, heldMountErr)
	}
	namedParent, err := directory.Stat(".")
	heldParent, heldErr := owner.parent.Stat()
	if err != nil || heldErr != nil || apkRemovalHostIdentity(namedParent) != view.Parent || apkRemovalHostIdentity(heldParent) != view.Parent {
		return "", errors.Join(errors.New("APK manager mutex parent changed"), err, heldErr)
	}
	named, err := directory.Lstat(path.Base(view.Path))
	held, heldErr := entry.file.Stat()
	if err != nil || heldErr != nil || apkRemovalHostIdentity(named) != view.Held || apkRemovalHostIdentity(held) != view.Held || named.Mode() != 0600 || named.Size() != 0 || !reader.trusted(named, false, true) {
		return "", errors.Join(errors.New("APK manager mutex name or held inode changed"), err, heldErr)
	}
	mount, err := openRCWireGuardMutexMount(entry.file)
	if err != nil || mount != view.MountID {
		return "", errors.Join(errors.New("APK manager mutex mount changed"), err)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(entry.file.Fd()), &fs); err != nil {
		return "", err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC && fs.Type != unix.TMPFS_MAGIC {
		return "", errors.New("APK manager mutex requires supported local flock semantics")
	}
	// Authenticate the numeric current-process directory, fdinfo parent and
	// opened leaf on the retained procfs mount before interpreting lock bytes.
	// This reader does not acquire, replace or release the manager descriptor.
	raw, err := readAPKRemovalProducerStoreLock(ctx, entry.file)
	if err != nil {
		return "", err
	}
	if _, err := parseAPKRemovalDescriptorFlock(raw, owner.record.Process.PID, view.Held.Inode, mount); err != nil {
		return "", err
	}
	digest := apkTransitionDigest(raw)
	if view.FDInfoSHA256 != "" && view.FDInfoSHA256 != digest {
		return "", errors.New("APK manager mutex original kernel description changed")
	}
	return digest, nil
}

// Projection is exact and local to this owner. It changes only the comparison
// image for our two originally absent names and their directory membership.
// It never edits original evidence, ignores an unrelated member, or turns a
// durable record into live lock authority.
func (owner *apkRemovalManagerCustody) checkOriginalInputs(ctx context.Context, project bool) error {
	reader, err := owner.reader()
	if err != nil {
		return err
	}
	for _, expected := range owner.original {
		if err := ctx.Err(); err != nil {
			return err
		}
		owned := false
		if project {
			for i := range owner.mutexes {
				if expected.Path == owner.mutexes[i].view.Path {
					if expected != owner.mutexes[i].view.Original {
						return errors.New("APK manager original absence changed")
					}
					if _, err := owner.checkMutex(ctx, i); err != nil {
						return err
					}
					owned = true
				}
			}
		}
		if owned {
			continue
		}
		if project && expected.Path == openRCWireGuardMutexDirectory+"/membership" {
			entries, err := reader.entries(openRCWireGuardMutexDirectory)
			if err != nil {
				return err
			}
			var names []string
			seen := 0
			for _, entry := range entries {
				if entry.Name() == "syswarden-core" || entry.Name() == "syswarden-firewall" {
					seen++
					continue
				}
				names = append(names, entry.Name())
			}
			if seen != 2 || expected.Kind != "membership" || apkTransitionDigest([]byte(strings.Join(names, "\n"))) != expected.ContentSHA256 {
				return errors.New("APK manager mutex membership differs outside exact held names")
			}
			continue
		}
		current, err := observeAPKRemovalDormantInput(reader, expected)
		if err != nil || current != expected {
			return errors.Join(errors.New("APK manager original input changed"), err)
		}
	}
	return nil
}

func (owner *apkRemovalManagerCustody) Revalidate(ctx context.Context) (result error) {
	if owner == nil || ctx == nil {
		return errors.New("APK manager custody is absent")
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if result != nil {
			owner.failed = true
		}
	}()
	if owner.closed || owner.failed || len(owner.mutexes) != 2 || owner.root == nil || owner.parent == nil {
		return errors.New("APK manager custody is incomplete, closed or refused")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != owner.record.BootID {
		return errors.Join(errors.New("APK manager custody boot changed"), err)
	}
	process, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || process != owner.record.Process {
		return errors.Join(errors.New("APK manager custody process changed"), err)
	}
	for range 2 {
		engine, err := owner.engineDigest()
		if err != nil || engine != owner.record.EngineSHA256 {
			return errors.Join(errors.New("APK manager qualified engine changed"), err)
		}
		if err := owner.checkOriginalInputs(ctx, true); err != nil {
			return err
		}
	}
	for i := range owner.mutexes {
		if _, err := owner.checkMutex(ctx, i); err != nil {
			return err
		}
	}
	if owner.receipts != nil {
		if err := errors.Join(owner.receipts.journal.Revalidate(ctx), owner.receipts.checkNames(ctx)); err != nil {
			return err
		}
		// Journal hashing must not leave the actual held mutex proof stale.
		for i := range owner.mutexes {
			if _, err := owner.checkMutex(ctx, i); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (owner *apkRemovalManagerCustody) ReceiptBinding() apkRemovalManagerReceiptBinding {
	if owner == nil {
		return apkRemovalManagerReceiptBinding{}
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return owner.receipts.Binding()
}

// Record is a copy for prospective retention, including partial acquisition
// debt. It grants no authority and remains cleanup-required after Close.
func (owner *apkRemovalManagerCustody) Record() apkRemovalManagerCustodyRecord {
	if owner == nil {
		return apkRemovalManagerCustodyRecord{}
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	view := owner.record
	view.Mutexes = make([]apkRemovalManagerMutexRecord, len(owner.mutexes))
	for i := range owner.mutexes {
		view.Mutexes[i] = owner.mutexes[i].view
	}
	return view
}

func (owner *apkRemovalManagerCustody) Close() error {
	if owner == nil {
		return nil
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return nil
	}
	owner.closed = true
	var result error
	for i := len(owner.mutexes) - 1; i >= 0; i-- {
		result = errors.Join(result, owner.mutexes[i].file.Close())
	}
	if owner.receipts != nil {
		// A release receipt records only our closed descriptors and retained
		// names. It cannot claim globally unlocked state or restored absence.
		if result == nil {
			result = errors.Join(result, owner.receipts.recordReleased(context.Background(), owner))
		}
		result = errors.Join(result, owner.receipts.Close())
	}
	if owner.parent != nil {
		result = errors.Join(result, owner.parent.Close())
	}
	if owner.directory != nil {
		result = errors.Join(result, owner.directory.Close())
	}
	if owner.root != nil {
		result = errors.Join(result, owner.root.Close())
	}
	return result
}
