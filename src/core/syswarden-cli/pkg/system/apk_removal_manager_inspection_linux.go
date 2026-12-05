//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// APKRemovalManagerReview describes exact retained bytes, not historical truth
// or present host state. The candidate digest selects one attempt. It does not
// authenticate that attempt's mutable receipt tail or reconstruct any owner.
type APKRemovalManagerReview struct {
	Schema                         string `json:"schema"`
	CandidateSHA256                string `json:"candidate_sha256"`
	PackageName                    string `json:"package_name,omitempty"`
	State                          string `json:"state"`
	CandidateObserved              bool   `json:"candidate_observed"`
	IntentObserved                 bool   `json:"intent_observed"`
	CreatedReceipts                int    `json:"created_receipts"`
	AcquiredReceipts               int    `json:"acquired_receipts"`
	OwnerDescriptorClosureRecorded bool   `json:"owner_descriptor_closure_recorded"`
	TailIndependentlyAuthenticated bool   `json:"tail_independently_authenticated"`
	OriginalReleaseAuthenticated   bool   `json:"original_release_authenticated"`
	LiveCustody                    bool   `json:"live_custody"`
	ConsumerExclusion              bool   `json:"consumer_exclusion"`
	RecoveryRequired               bool   `json:"recovery_required"`
	RecoveryAuthorized             bool   `json:"recovery_authorized"`
	MutationAuthorized             bool   `json:"mutation_authorized"`
}

// InspectAPKRemovalManagerPreparation never creates a store, repairs a receipt,
// adopts a manager mutex, publishes a keeper journal or acknowledges a hook.
func InspectAPKRemovalManagerPreparation(ctx context.Context, candidateSHA256 string) (*APKRemovalManagerReview, error) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK manager preparation inspection requires root ownership")
	}
	return inspectAPKRemovalManagerPreparationAt(ctx, "/", candidateSHA256)
}

func inspectAPKRemovalManagerPreparationAt(ctx context.Context, host, digest string) (review *APKRemovalManagerReview, result error) {
	if !validSHA256(digest) {
		return nil, errors.New("APK manager preparation requires an exact lowercase candidate SHA-256")
	}
	store, err := openAPKRemovalStore(ctx, host, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, store.Revalidate(ctx), refuseAPKRemovalArchivalProducer(store, digest), store.Close())
		if result != nil {
			review = nil
		}
	}()
	if err := refuseAPKRemovalArchivalProducer(store, digest); err != nil {
		return nil, err
	}
	journal, err := openAPKRemovalKeeperJournalDirectory(ctx, filepath.Join(store.paths[3], "manager-"+digest), false)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, journal.Revalidate(ctx), journal.Close())
		if result != nil {
			review = nil
		}
	}()
	return inspectAPKRemovalManagerPreparationBytes(ctx, journal, digest)
}

func inspectAPKRemovalManagerPreparationBytes(ctx context.Context, journal *apkRemovalKeeperJournal, digest string) (*APKRemovalManagerReview, error) {
	if !validSHA256(digest) {
		return nil, errors.New("APK manager preparation candidate selector is invalid")
	}
	if err := journal.checkDirectories(ctx); err != nil {
		return nil, err
	}
	directory, err := journal.directory.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := directory.Readdirnames(8)
	closeErr := directory.Close()
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || closeErr != nil || len(names) > 7 {
		return nil, errors.Join(errors.New("APK manager preparation inventory is unsupported"), readErr, closeErr)
	}
	ordered := []string{"candidate.json", "intent.json", "syswarden-core.created.json", "syswarden-core.acquired.json", "syswarden-firewall.created.json", "syswarden-firewall.acquired.json", "released-retained.json"}
	present := make(map[string]bool, len(names))
	for _, name := range names {
		present[name] = true
	}
	for _, name := range ordered {
		delete(present, name)
	}
	if len(present) != 0 {
		return nil, errors.New("APK manager preparation contains unknown evidence")
	}
	for _, name := range names {
		present[name] = true
	}
	review := &APKRemovalManagerReview{Schema: "syswarden-apk-removal-manager-review/v1", CandidateSHA256: digest, State: "attempt-directory-only", RecoveryRequired: true}
	if len(names) != 0 && !present["candidate.json"] {
		return nil, errors.New("APK manager preparation candidate is missing")
	}
	if len(names) > 1 && !present["intent.json"] {
		return nil, errors.New("APK manager preparation intent is missing")
	}
	// This local value uses only the pure chain validator. It has no journal,
	// host, writer, independent binding or live owner and never escapes.
	chain := &apkRemovalManagerReceiptStore{binding: apkRemovalManagerReceiptBinding{Schema: apkRemovalManagerReceiptSchema}}
	var candidate []byte
	for _, name := range ordered {
		if !present[name] {
			continue
		}
		raw, err := captureAPKRemovalManagerInspectionLeaf(ctx, journal, name)
		if err != nil {
			return nil, err
		}
		switch name {
		case "candidate.json":
			if apkTransitionDigest(raw) != digest {
				return nil, errors.New("APK manager preparation candidate differs from selector")
			}
			var record apkRemovalKeeperJournalRecord
			if err := decodeAPKTransitionJSON(raw, &record); err != nil {
				return nil, err
			}
			canonical, err := apkExecutionJSON(record)
			if err != nil || record.Schema != apkRemovalKeeperDormantJournalSchema || !bytes.Equal(canonical, raw) {
				return nil, errors.Join(errors.New("APK manager candidate is not exact supported evidence"), err)
			}
			if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
				return nil, err
			}
			candidate = raw
			review.CandidateObserved, review.PackageName = true, record.Plan.Original.Selected.PackageName
			review.State = "candidate-only"
		case "intent.json":
			if err := decodeAPKTransitionJSON(raw, &chain.intent); err != nil {
				return nil, err
			}
			canonical, err := apkExecutionJSON(chain.intent)
			if err != nil || !bytes.Equal(canonical, raw) {
				return nil, errors.Join(errors.New("APK manager intent is not exact canonical evidence"), err)
			}
			if err := validateAPKRemovalManagerIntent(chain.intent, candidate); err != nil {
				return nil, err
			}
			review.IntentObserved, review.State = true, "intent-only"
		default:
			var receipt apkRemovalManagerReceipt
			if err := decodeAPKTransitionJSON(raw, &receipt); err != nil {
				return nil, err
			}
			want, err := chain.checkReceipt(receipt)
			canonical, canonicalErr := apkExecutionJSON(receipt)
			if err != nil || canonicalErr != nil || want != name || !bytes.Equal(canonical, raw) {
				return nil, errors.Join(errors.New("APK manager receipt phase or byte chain differs"), err, canonicalErr)
			}
			chain.acceptReceipt(receipt)
			review.State = "acquisition-recorded"
		}
		chain.binding.Leaves = append(chain.binding.Leaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: apkTransitionDigest(raw)})
	}
	review.CreatedReceipts, review.AcquiredReceipts = len(chain.created), len(chain.acquired)
	review.OwnerDescriptorClosureRecorded = chain.released
	if chain.released {
		review.State = "released-retained-recorded"
	}
	if err := journal.Revalidate(ctx); err != nil {
		return nil, err
	}
	return review, nil
}

// Retain each original read descriptor before exposing any observation. Final
// journal revalidation rejects same-byte path replacement and changed inventory.
func captureAPKRemovalManagerInspectionLeaf(ctx context.Context, journal *apkRemovalKeeperJournal, name string) (_ []byte, result error) {
	switch name {
	case "candidate.json", "intent.json", "syswarden-core.created.json", "syswarden-core.acquired.json", "syswarden-firewall.created.json", "syswarden-firewall.acquired.json", "released-retained.json":
	default:
		return nil, errors.New("APK manager inspection leaf name is unsupported")
	}
	if _, exists := journal.leaves[name]; exists {
		return nil, errors.New("APK manager inspection leaf was already retained")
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
		return nil, errors.New("APK manager inspection leaf metadata is unsafe")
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
