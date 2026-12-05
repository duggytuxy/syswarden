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
	"syscall"

	"golang.org/x/sys/unix"
)

// Discovery deliberately returns data only. Reopening protected receipt bytes
// never recreates original pidfds, the supervisor channel, any consumer owner,
// package database custody, mutation authority or a fresh-process recovery grant.
type apkRemovalWitnessReview struct {
	Schema                        string `json:"schema"`
	Transaction                   string `json:"transaction"`
	State                         string `json:"state"`
	Sequence                      uint64 `json:"sequence"`
	CandidateSHA256               string `json:"candidate_sha256"`
	PlanSHA256                    string `json:"plan_sha256"`
	ReceiptSHA256                 string `json:"receipt_sha256"`
	HeadSHA256                    string `json:"head_sha256"`
	PreparationCommitRecorded     bool   `json:"preparation_commit_recorded"`
	OriginalFamilyClosureRecorded bool   `json:"original_family_closure_recorded"`
	ManagerNameCleanupRequired    bool   `json:"manager_name_cleanup_required"`
	RecoveryRequired              bool   `json:"recovery_required"`
	MutationAuthorized            bool   `json:"mutation_authorized"`
	RecoveryAuthorized            bool   `json:"recovery_authorized"`
	HookAcknowledgmentAuthorized  bool   `json:"hook_acknowledgment_authorized"`
}

func inspectAPKRemovalWitnessAt(ctx context.Context, host string) (review *apkRemovalWitnessReview, result error) {
	store, err := openAPKRemovalWitnessStore(ctx, host)
	if err != nil {
		return nil, err
	}
	w := &apkRemovalWitness{store: store}
	w.owner = w
	defer func() {
		result = errors.Join(result, w.Close())
		if result != nil {
			review = nil
		}
	}()
	// Do not inspect a moving tail, reacquire a vanished original owner's
	// descriptor, or infer ownership from a checkpoint record. This is a fresh
	// store lease for observation only, separate from any native package lock.
	if err := unix.Flock(store.directories[3].fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	if err := checkAPKRemovalProducerStoreLock(ctx, store); err != nil {
		return nil, err
	}
	w.head, err = store.directories[3].root.OpenFile(apkRemovalWitnessHeadName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(errors.New("APK witness has no complete fixed checkpoint; preserve all partial debt"), err)
	}
	info, err := w.head.Stat()
	if err != nil {
		return nil, err
	}
	w.headIdentity = apkRemovalHostIdentity(info)
	if w.headIdentity.Mode != syscall.S_IFREG|0400 || w.headIdentity.Links != 1 || int64(w.headIdentity.UID) != int64(os.Geteuid()) || int64(w.headIdentity.GID) != int64(os.Getegid()) || w.headIdentity.Size <= 0 || w.headIdentity.Size > apkRemovalWitnessHeadLimit {
		return nil, errors.New("APK witness fixed checkpoint metadata is unsafe or incomplete")
	}
	w.headRaw, err = io.ReadAll(io.NewSectionReader(w.head, 0, w.headIdentity.Size))
	if err != nil || int64(len(w.headRaw)) != w.headIdentity.Size {
		return nil, errors.Join(io.ErrUnexpectedEOF, err)
	}
	if err := w.checkHead(ctx); err != nil {
		return nil, err
	}
	heads, err := decodeAPKRemovalWitnessHeads(w.headRaw)
	if err != nil || len(heads) == 0 {
		return nil, errors.Join(errors.New("APK witness checkpoint has no complete original intent"), err)
	}
	w.transaction = heads[0].Transaction
	w.sequence = heads[len(heads)-1].Sequence
	w.tail = heads[len(heads)-1].ReceiptSHA256
	if err := apkRemovalProducerDirectoryNames(store.directories[3], map[string]bool{w.transaction: true, apkRemovalWitnessHeadName: true}); err != nil {
		return nil, err
	}
	parent, err := duplicateAPKRemovalProducerDirectory(store.directories[3])
	if err != nil {
		return nil, err
	}
	w.journal = &apkRemovalKeeperJournal{path: filepath.Join(store.paths[3], w.transaction), parent: parent, leaves: map[string]apkRemovalKeeperJournalLeaf{}}
	w.journal.directory, err = openAPKRemovalProducerChild(ctx, store.directories[3], w.transaction, false)
	if err != nil {
		return nil, err
	}
	var receipts []apkRemovalWitnessReceipt
	for _, head := range heads {
		name := apkRemovalWitnessReceiptName(head.Sequence)
		if err := w.journal.capture(name, head.ReceiptSHA256, apkRemovalWitnessPacketLimit); err != nil {
			return nil, errors.Join(errors.New("APK witness receipt tail is missing or differs from the fixed checkpoint"), err)
		}
		leaf := w.journal.leaves[name]
		raw, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
		if err != nil {
			return nil, err
		}
		var receipt apkRemovalWitnessReceipt
		if err := decodeAPKTransitionJSON(raw, &receipt); err != nil {
			return nil, err
		}
		canonical, err := apkExecutionJSON(receipt)
		if err != nil || !bytes.Equal(raw, canonical) {
			return nil, errors.Join(errors.New("APK witness immutable receipt is noncanonical"), err)
		}
		receipts = append(receipts, receipt)
	}
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	review, err = validateAPKRemovalWitnessReceipts(receipts, heads)
	if err != nil {
		return nil, err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != receipts[0].BootID {
		return nil, errors.Join(errors.New("APK witness discovery requires the original kernel boot; preserve new-boot recovery debt"), err)
	}
	review.HeadSHA256 = apkTransitionDigest(w.headRaw)
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	boot, err = observeAPKRemovalKeeperBoot()
	if err != nil || boot != receipts[0].BootID {
		return nil, errors.Join(errors.New("APK witness boot changed during discovery"), err)
	}
	return review, nil
}

func validateAPKRemovalWitnessReceipts(receipts []apkRemovalWitnessReceipt, heads []apkRemovalWitnessHead) (*apkRemovalWitnessReview, error) {
	if len(receipts) == 0 || len(receipts) != len(heads) || len(receipts) > apkRemovalWitnessMaximumRecords {
		return nil, errors.New("APK witness original receipt sequence is incomplete")
	}
	first := receipts[0]
	if first.Intent == nil || first.Operation != "intent" || len(first.Phase) != 0 {
		return nil, errors.New("APK witness first receipt is not the original preparation intent")
	}
	var candidate apkRemovalKeeperJournalRecord
	if err := decodeAPKTransitionJSON(first.Intent.Candidate, &candidate); err != nil {
		return nil, err
	}
	if err := validateAPKRemovalWitnessIntentData(first.Intent, candidate.Plan, first.Outside, first.Keeper, first.Helper); err != nil {
		return nil, err
	}
	plan, err := apkRemovalBarrierPlanDigest(candidate.Plan)
	if err != nil || first.PlanSHA256 != plan || first.CandidateSHA256 != apkTransitionDigest(first.Intent.Candidate) || first.BootID != candidate.Plan.Original.BootID || first.Supervisor != candidate.Plan.Supervisor || first.Native != candidate.Plan.Native || first.Keeper.ParentPID != first.Outside.PID || first.Outside.PID <= 1 || first.Outside.Start == 0 || !validSHA256(first.Outside.Executable.SHA256) {
		return nil, errors.Join(errors.New("APK witness original identity and source bindings differ"), err)
	}
	base := first
	base.Operation, base.Challenge, base.PreviousSHA256 = "", "", ""
	base.Sequence, base.Intent, base.Phase = 0, nil, nil
	challenges := map[string]bool{}
	committed, terminal := false, false
	state := "intent-recorded"
	for i, receipt := range receipts {
		head := heads[i]
		raw, err := apkExecutionJSON(receipt)
		previous := ""
		if i > 0 {
			previous = heads[i-1].ReceiptSHA256
		}
		if err != nil || head.Schema != apkRemovalWitnessHeadSchema || !validAPKRemovalWitnessTransaction(head.Transaction) || head.PreviousSHA256 != previous || apkTransitionDigest(raw) != head.ReceiptSHA256 {
			return nil, errors.Join(errors.New("APK witness checkpoint does not bind the exact immutable receipt"), err)
		}
		if terminal || receipt.Schema != apkRemovalWitnessReceiptSchema || receipt.Transaction != head.Transaction || receipt.Sequence != uint64(i+1) || receipt.Sequence != head.Sequence || receipt.PreviousSHA256 != head.PreviousSHA256 || !validSHA256(receipt.Challenge) || challenges[receipt.Challenge] || !receipt.RecoveryRequired || receipt.MutationAuthorized || receipt.RecoveryAuthorized || receipt.HookAcknowledgmentAuthorized {
			return nil, errors.New("APK witness receipt is replayed, out of order or grants unsupported authority")
		}
		challenges[receipt.Challenge] = true
		value := receipt
		value.Operation, value.Challenge, value.PreviousSHA256 = "", "", ""
		value.Sequence, value.Intent, value.Phase = 0, nil, nil
		if !reflect.DeepEqual(value, base) {
			return nil, errors.New("APK witness receipt changes its original identity or source binding")
		}
		if i == 0 {
			continue
		}
		if receipt.Intent != nil || len(receipt.Phase) == 0 || len(receipt.Phase) > apkRemovalWitnessPhaseLimit {
			return nil, errors.New("APK witness phase bytes are missing or exceed their fixed bound")
		}
		switch receipt.Operation {
		case "commit":
			if i != 1 || committed {
				return nil, errors.New("APK witness commit was repeated or delayed")
			}
			committed, state = true, "preparation-commit-recorded"
		case "progress":
			if !committed {
				return nil, errors.New("APK witness progress precedes its durable commit")
			}
			state = "progress-recorded"
		case "terminal":
			terminal, state = true, "terminal-retained-debt"
		default:
			return nil, errors.New("APK witness phase kind is unsupported")
		}
	}
	last := heads[len(heads)-1]
	return &apkRemovalWitnessReview{
		Schema: "syswarden-apk-removal-witness-review/v1", Transaction: first.Transaction,
		State: state, Sequence: last.Sequence, CandidateSHA256: first.CandidateSHA256,
		PlanSHA256: first.PlanSHA256, ReceiptSHA256: last.ReceiptSHA256,
		PreparationCommitRecorded: committed, OriginalFamilyClosureRecorded: terminal,
		ManagerNameCleanupRequired: true, RecoveryRequired: true,
	}, nil
}
