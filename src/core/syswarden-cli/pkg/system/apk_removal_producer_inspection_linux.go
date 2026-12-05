//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"

	"golang.org/x/sys/unix"
)

// APKRemovalProducerReview reports observed archival bytes only. Neither an
// internally consistent tail nor a recorded release reconstructs live custody.
type APKRemovalProducerReview struct {
	Schema                         string `json:"schema"`
	CandidateSHA256                string `json:"candidate_sha256"`
	PackageName                    string `json:"package_name"`
	State                          string `json:"state"`
	IntentObserved                 bool   `json:"intent_observed"`
	OriginalLeaves                 int    `json:"original_leaves"`
	PayloadObserved                bool   `json:"payload_observed"`
	PreparedObserved               bool   `json:"prepared_observed"`
	RecoveryRequired               bool   `json:"recovery_required"`
	TailIndependentlyAuthenticated bool   `json:"tail_independently_authenticated"`
	OriginalReleaseAuthenticated   bool   `json:"original_release_authenticated"`
	LiveCustody                    bool   `json:"live_custody"`
	ConsumerExclusion              bool   `json:"consumer_exclusion"`
	ActionableJournal              bool   `json:"actionable_journal"`
	RecoveryAuthorized             bool   `json:"recovery_authorized"`
	MutationAuthorized             bool   `json:"mutation_authorized"`
	HookAcknowledgmentAuthorized   bool   `json:"hook_acknowledgment_authorized"`
}

// InspectAPKRemovalArchivalProducer never creates, repairs, promotes or deletes
// retained evidence. The two older selectors continue to refuse this namespace.
func InspectAPKRemovalArchivalProducer(ctx context.Context, digest string) (*APKRemovalProducerReview, error) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK archival inspection requires root ownership")
	}
	return inspectAPKRemovalArchivalProducerAt(ctx, "/", digest)
}

type apkProducerInspection struct {
	store        *apkRemovalStore
	journals     []*apkRemovalKeeperJournal
	inventories  []map[string]bool
	payloadJoins []*apkProducerInspectionPayloadJoin
}

func (v *apkProducerInspection) close() error {
	var result error
	for _, join := range v.payloadJoins {
		result = errors.Join(result, join.child.file.Close(), join.child.root.Close())
	}
	for i := len(v.journals) - 1; i >= 0; i-- {
		result = errors.Join(result, v.journals[i].Close())
	}
	return errors.Join(result, v.store.Close())
}
func (v *apkProducerInspection) check(ctx context.Context) error {
	if err := v.store.Revalidate(ctx); err != nil {
		return err
	}
	for i, j := range v.journals {
		if err := j.checkDirectories(ctx); err != nil {
			return err
		}
		if err := apkRemovalProducerDirectoryNames(j.directory, v.inventories[i]); err != nil {
			return err
		}
		for name := range j.leaves {
			if err := j.checkLeaf(ctx, name); err != nil {
				return err
			}
		}
		if j.payload != nil {
			if err := j.payload.RevalidateRetained(ctx); err != nil {
				return err
			}
			if err := apkRemovalProducerDirectoryNames(j.payload.execution, map[string]bool{"original-runtime": true, "original-runtime.json": true}); err != nil {
				return err
			}
		}
	}
	// Hashing later files cannot hide an earlier same-byte name substitution.
	for i, j := range v.journals {
		if err := j.checkDirectories(ctx); err != nil {
			return err
		}
		if err := apkRemovalProducerDirectoryNames(j.directory, v.inventories[i]); err != nil {
			return err
		}
		for name, leaf := range j.leaves {
			info, err := j.directory.root.Lstat(name)
			if err != nil || apkRemovalHostIdentity(info) != leaf.identity {
				return errors.Join(errors.New("APK archival inspection name changed during final sweep"), err)
			}
		}
	}
	for _, join := range v.payloadJoins {
		if err := join.check(ctx); err != nil {
			return err
		}
	}
	return v.store.Revalidate(ctx)
}
func (v *apkProducerInspection) open(ctx context.Context, parentPath string, parent *pinnedServiceDirectory, name string) (*apkRemovalKeeperJournal, map[string]bool, error) {
	p, err := duplicateAPKRemovalProducerDirectory(parent)
	if err != nil {
		return nil, nil, err
	}
	child, err := openAPKRemovalProducerChild(ctx, parent, name, false)
	if err != nil {
		return nil, nil, errors.Join(err, p.file.Close(), p.root.Close())
	}
	j := &apkRemovalKeeperJournal{path: filepath.Join(parentPath, name), parent: p, directory: child, leaves: map[string]apkRemovalKeeperJournalLeaf{}}
	v.journals = append(v.journals, j)
	f, err := child.root.Open(".")
	if err != nil {
		v.inventories = append(v.inventories, nil)
		return nil, nil, err
	}
	names, readErr := f.Readdirnames(12)
	closeErr := f.Close()
	inventory := map[string]bool{}
	for _, n := range names {
		inventory[n] = true
	}
	v.inventories = append(v.inventories, inventory)
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || closeErr != nil || len(names) > 11 || len(inventory) != len(names) {
		return nil, nil, errors.Join(errors.New("APK archival inspection inventory exceeds its bound"), readErr, closeErr)
	}
	return j, inventory, j.checkDirectories(ctx)
}
func apkProducerInspectionRaw(j *apkRemovalKeeperJournal, name string) ([]byte, error) {
	leaf, ok := j.leaves[name]
	if !ok {
		return nil, errors.New("APK archival inspection leaf is absent")
	}
	return io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
}

func inspectAPKRemovalArchivalProducerAt(ctx context.Context, host, digest string) (review *APKRemovalProducerReview, result error) {
	if !validSHA256(digest) {
		return nil, errors.New("APK archival inspection requires an exact lowercase candidate SHA-256")
	}
	store, err := openAPKRemovalStore(ctx, host, false)
	if err != nil {
		return nil, err
	}
	v := &apkProducerInspection{store: store}
	defer func() {
		result = errors.Join(result, v.check(ctx), v.close())
		if result != nil {
			review = nil
		}
	}()
	manager, _, err := v.open(ctx, store.paths[3], store.directories[3], "manager-"+digest)
	if err != nil {
		return nil, err
	}
	managerReview, err := inspectAPKRemovalManagerPreparationBytes(ctx, manager, digest)
	if err != nil || managerReview.AcquiredReceipts != 2 {
		return nil, errors.Join(errors.New("APK archival inspection requires the recorded complete manager prefix"), err)
	}
	candidate, err := apkProducerInspectionRaw(manager, "candidate.json")
	if err != nil {
		return nil, err
	}
	var record apkRemovalKeeperJournalRecord
	if err := decodeAPKTransitionJSON(candidate, &record); err != nil {
		return nil, err
	}
	var managerIntent apkRemovalManagerIntent
	raw, err := apkProducerInspectionRaw(manager, "intent.json")
	if err != nil {
		return nil, err
	}
	if err := decodeAPKTransitionJSON(raw, &managerIntent); err != nil {
		return nil, err
	}
	prefix := apkRemovalManagerReceiptBinding{Schema: apkRemovalManagerReceiptSchema}
	for _, name := range []string{"candidate.json", "intent.json", "syswarden-core.created.json", "syswarden-core.acquired.json", "syswarden-firewall.created.json", "syswarden-firewall.acquired.json"} {
		prefix.Leaves = append(prefix.Leaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: manager.leaves[name].sha256})
	}
	meta, names, err := v.open(ctx, store.paths[3], store.directories[3], apkRemovalArchivalProducerPrefix+digest)
	if err != nil {
		return nil, err
	}
	for name := range names {
		if name != "intent.json" && name != "prepared.json" && name != "original" {
			return nil, errors.New("APK archival inspection found unsupported producer debt")
		}
	}
	review = &APKRemovalProducerReview{Schema: "syswarden-apk-removal-producer-review/v1", CandidateSHA256: digest, PackageName: record.Plan.Original.Selected.PackageName, State: "producer-directory-only", RecoveryRequired: true}
	if len(names) == 0 {
		return review, nil
	}
	if !names["intent.json"] {
		return nil, errors.New("APK archival inspection intent is missing")
	}
	raw, err = captureAPKRemovalProducerInspectionLeaf(ctx, meta, "intent.json")
	if err != nil {
		return nil, err
	}
	var intent apkRemovalArchivalProducerIntent
	if err := decodeAPKTransitionJSON(raw, &intent); err != nil {
		return nil, err
	}
	if intent.Schema != apkRemovalArchivalProducerSchema || intent.CandidateSHA256 != digest || intent.ManagerDirectory != "manager-"+digest || intent.OriginalDirectory != "original" || !reflect.DeepEqual(intent.ManagerReceipts, prefix) || intent.Observer != managerIntent.Process || intent.BootID != managerIntent.BootID || intent.Store.Inode == 0 || intent.StoreMountID == 0 || intent.ConsumerExclusion || intent.RecoveryAuthorized || intent.HookAcknowledgmentAuthorized {
		return nil, errors.New("APK archival intent differs from the observed manager prefix")
	}
	review.IntentObserved = true
	review.State = "intent-only"
	if !names["original"] {
		if names["prepared.json"] {
			return nil, errors.New("APK archival prepared record lacks original bytes")
		}
		return review, nil
	}
	original, originalNames, err := v.open(ctx, meta.path, meta.directory, "original")
	if err != nil {
		return nil, err
	}
	original.record = record
	original.digest = digest
	order := []string{apkRemovalArchivalOnlyLeaf, "original.snapshot", apkRemovalHostLeaf, apkRemovalReleaseManifest, apkRemovalReleaseSignature, apkRemovalReleaseArchive, apkRemovalDormantServicesLeaf, "original.json"}
	known := map[string]bool{apkRemovalKeeperPayloadDirectory: true}
	for _, name := range order {
		known[name] = true
	}
	for name := range originalNames {
		if !known[name] {
			return nil, errors.New("APK archival original contains unsupported or pending debt")
		}
	}
	review.State = "original-directory-only"
	missing := false
	marker := apkRemovalArchivalProducerBinding{Schema: apkRemovalArchivalProducerSchema, Directory: apkRemovalArchivalProducerPrefix + digest, CandidateSHA256: digest, IntentSHA256: meta.leaves["intent.json"].sha256, CleanupRequired: true}
	markerRaw, err := apkExecutionJSON(marker)
	if err != nil {
		return nil, err
	}
	leaves := original.releaseLeaves()
	leaves[apkRemovalArchivalOnlyLeaf] = apkRemovalReleaseLeaf{apkTransitionDigest(markerRaw), apkRemovalManagerReceiptLimit}
	leaves["original.snapshot"] = apkRemovalReleaseLeaf{record.Plan.SnapshotSHA256, apkRemovalSnapshotLimit}
	leaves[apkRemovalHostLeaf] = apkRemovalReleaseLeaf{record.OriginalHostSHA256, apkRemovalHostLimit}
	leaves[apkRemovalDormantServicesLeaf] = apkRemovalReleaseLeaf{record.OriginalDormantServicesSHA256, apkRemovalDormantServicesLimit}
	leaves["original.json"] = apkRemovalReleaseLeaf{digest, 2 << 20}
	for _, name := range order {
		if !originalNames[name] {
			missing = true
			continue
		}
		if missing {
			return nil, errors.New("APK archival original has a publication gap")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		binding := leaves[name]
		if err := original.capture(name, binding.digest, binding.limit); err != nil {
			return nil, err
		}
		review.OriginalLeaves++
	}
	if review.OriginalLeaves > 0 {
		review.State = "original-prefix"
	}
	if originalNames[apkRemovalHostLeaf] {
		if _, err := original.readHostEvidence(); err != nil {
			return nil, err
		}
	}
	if originalNames[apkRemovalDormantServicesLeaf] {
		if _, err := original.readDormantServices(); err != nil {
			return nil, err
		}
	}
	if originalNames["original.snapshot"] {
		snapshot, err := original.originalSnapshot()
		if err != nil {
			return nil, err
		}
		if err := snapshot.Close(); err != nil {
			return nil, err
		}
	}
	if originalNames[apkRemovalKeeperPayloadDirectory] {
		if review.OriginalLeaves != len(order) {
			return nil, errors.New("APK archival payload precedes the complete original prefix")
		}
		// This read-only payload verifier retains its own exact ancestry. It cannot
		// open a keeper journal or restore payload, and grants no live authority.
		join, err := retainAPKProducerInspectionPayloadJoin(ctx, original)
		if err != nil {
			return nil, err
		}
		v.payloadJoins = append(v.payloadJoins, join)
		original.payload, err = reopenAPKOriginalPayloadAt(ctx, host, filepath.Join(original.path, apkRemovalKeeperPayloadDirectory), record.OriginalPayload, record.OriginalPayloadSHA256)
		if err != nil {
			return nil, err
		}
		if err := join.check(ctx); err != nil {
			return nil, err
		}
		review.PayloadObserved = true
		review.State = "original-retained"
	}
	if names["prepared.json"] {
		if !review.PayloadObserved {
			return nil, errors.New("APK archival prepared record lacks complete retained payload")
		}
		raw, err := captureAPKRemovalProducerInspectionLeaf(ctx, meta, "prepared.json")
		if err != nil {
			return nil, err
		}
		var prepared apkRemovalArchivalProducerPrepared
		if err := decodeAPKTransitionJSON(raw, &prepared); err != nil {
			return nil, err
		}
		expected := apkRemovalArchivalProducerPrepared{Schema: apkRemovalArchivalProducerSchema, IntentSHA256: marker.IntentSHA256, CandidateSHA256: digest, OriginalPayloadSHA256: record.OriginalPayloadSHA256, CleanupRequired: true}
		for name, leaf := range original.leaves {
			expected.OriginalLeaves = append(expected.OriginalLeaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: leaf.sha256})
		}
		sort.Slice(expected.OriginalLeaves, func(i, j int) bool { return expected.OriginalLeaves[i].Name < expected.OriginalLeaves[j].Name })
		if !reflect.DeepEqual(prepared, expected) {
			return nil, errors.New("APK archival prepared record differs from retained bytes")
		}
		review.PreparedObserved = true
		review.State = "prepared-recorded"
	}
	return review, nil
}

func captureAPKRemovalProducerInspectionLeaf(ctx context.Context, journal *apkRemovalKeeperJournal, name string) (_ []byte, result error) {
	switch name {
	case "intent.json", "prepared.json":
	default:
		return nil, errors.New("APK archival inspection leaf name is unsupported")
	}
	if _, exists := journal.leaves[name]; exists {
		return nil, errors.New("APK archival inspection leaf was already retained")
	}
	file, err := journal.directory.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			delete(journal.leaves, name)
			result = errors.Join(result, file.Close())
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Mode != syscall.S_IFREG|0400 || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Geteuid()) || int64(stat.Gid) != int64(os.Getegid()) || stat.Size <= 0 || stat.Size > apkRemovalManagerReceiptLimit {
		return nil, errors.New("APK archival inspection leaf metadata is unsafe")
	}
	raw, err := io.ReadAll(io.LimitReader(file, apkRemovalManagerReceiptLimit+1))
	if err != nil || int64(len(raw)) != stat.Size {
		return nil, errors.Join(io.ErrUnexpectedEOF, err)
	}
	journal.leaves[name] = apkRemovalKeeperJournalLeaf{file: file, identity: apkTransitionStat(stat), sha256: apkTransitionDigest(raw), limit: apkRemovalManagerReceiptLimit}
	if err := journal.checkLeaf(ctx, name); err != nil {
		return nil, err
	}
	return raw, nil
}

// The read-only payload verifier has its own ancestry. Join it explicitly to
// the child captured beneath the original journal before any path-based read.
type apkProducerInspectionPayloadJoin struct {
	original *apkRemovalKeeperJournal
	child    *pinnedServiceDirectory
	identity apkTransitionIdentity
	mount    uint64
}

func retainAPKProducerInspectionPayloadJoin(ctx context.Context, original *apkRemovalKeeperJournal) (_ *apkProducerInspectionPayloadJoin, result error) {
	if err := original.checkDirectories(ctx); err != nil {
		return nil, err
	}
	child, err := openAPKRemovalProducerChild(ctx, original.directory, apkRemovalKeeperPayloadDirectory, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, child.file.Close(), child.root.Close())
		}
	}()
	info, err := child.file.Stat()
	if err != nil {
		return nil, err
	}
	mount, err := openRCWireGuardMutexMount(child.file)
	if err != nil {
		return nil, err
	}
	join := &apkProducerInspectionPayloadJoin{original: original, child: child, identity: apkRemovalHostIdentity(info), mount: mount}
	return join, join.check(ctx)
}
func (join *apkProducerInspectionPayloadJoin) check(ctx context.Context) error {
	if join == nil || join.original == nil || join.child == nil {
		return errors.New("APK archival payload has no retained parent join")
	}
	if err := join.original.checkDirectories(ctx); err != nil {
		return err
	}
	held, e1 := join.child.file.Stat()
	rooted, e2 := join.child.root.Stat(".")
	named, e3 := join.original.directory.root.Lstat(apkRemovalKeeperPayloadDirectory)
	mount, e4 := openRCWireGuardMutexMount(join.child.file)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return errors.Join(e1, e2, e3, e4)
	}
	if apkRemovalHostIdentity(held) != join.identity || apkRemovalHostIdentity(rooted) != join.identity || apkRemovalHostIdentity(named) != join.identity || mount != join.mount {
		return errors.New("APK archival retained payload child changed")
	}

	var namedMount unix.Statx_t
	if err := unix.Statx(join.original.directory.fd, apkRemovalKeeperPayloadDirectory, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID|unix.STATX_INO, &namedMount); err != nil || namedMount.Mask&(unix.STATX_MNT_ID|unix.STATX_INO) != unix.STATX_MNT_ID|unix.STATX_INO || namedMount.Mnt_id != join.mount || namedMount.Ino != join.identity.Inode {
		return errors.Join(errors.New("APK archival named payload mount changed"), err)
	}
	rootedFile, err := join.child.root.Open(".")
	if err != nil {
		return err
	}
	rootedMount, mountErr := openRCWireGuardMutexMount(rootedFile)
	closeErr := rootedFile.Close()
	if mountErr != nil || closeErr != nil || rootedMount != join.mount {
		return errors.Join(errors.New("APK archival rooted payload mount changed"), mountErr, closeErr)
	}
	if payload := join.original.payload; payload != nil {
		if payload.execution == nil {
			return errors.New("APK archival payload execution directory is absent")
		}
		reopened, err := payload.execution.file.Stat()
		reopenedMount, mountErr := openRCWireGuardMutexMount(payload.execution.file)
		if err != nil || mountErr != nil || apkRemovalHostIdentity(reopened) != join.identity || reopenedMount != join.mount {
			return errors.Join(errors.New("APK archival payload observations have different parents"), err, mountErr)
		}
	}
	return ctx.Err()
}
