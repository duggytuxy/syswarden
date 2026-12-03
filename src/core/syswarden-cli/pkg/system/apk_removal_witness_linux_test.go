//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// These protected files are deliberately synthetic reader inputs. They do not
// construct the live supervisor or exercise publication, consumer exclusion,
// native execution, mutation, recovery or hook acknowledgement authority.
func apkRemovalWitnessEvidenceFixture(t *testing.T) ([]apkRemovalWitnessReceipt, []apkRemovalWitnessHead) {
	t.Helper()
	host, record, _, evidence, _ := apkDormantServicesFixture(t, "syswarden-base")
	_, record = apkDormantServicesCapture(t, host, record, evidence)
	candidate, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	outside := apkNativeProcess{PID: record.Keeper.ParentPID, ParentPID: 1, Start: 5, Executable: record.Keeper.Executable}
	storeInfo, err := os.Stat(filepath.Join(host, "var/backups/syswarden-apk-removals-v1"))
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(candidate)
	intent := apkRemovalArchivalProducerIntent{Schema: apkRemovalArchivalProducerSchema, CandidateSHA256: digest, ManagerDirectory: "manager-" + digest, OriginalDirectory: "original", Store: apkRemovalHostIdentity(storeInfo), StoreMountID: 1, Observer: outside, BootID: record.Plan.Original.BootID, ManagerReceipts: apkRemovalManagerReceiptBinding{Schema: apkRemovalManagerReceiptSchema}}
	for _, name := range []string{"candidate.json", "intent.json", "syswarden-core.created.json", "syswarden-core.acquired.json", "syswarden-firewall.created.json", "syswarden-firewall.acquired.json"} {
		value := apkTransitionDigest([]byte(name))
		if name == "candidate.json" {
			value = digest
		}
		intent.ManagerReceipts.Leaves = append(intent.ManagerReceipts.Leaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: value})
	}
	intentRaw, err := apkExecutionJSON(intent)
	if err != nil {
		t.Fatal(err)
	}
	marker := apkRemovalArchivalProducerBinding{Schema: apkRemovalArchivalProducerSchema, Directory: apkRemovalArchivalProducerPrefix + digest, CandidateSHA256: digest, IntentSHA256: apkTransitionDigest(intentRaw), CleanupRequired: true}
	markerRaw, err := apkExecutionJSON(marker)
	if err != nil {
		t.Fatal(err)
	}
	journal := &apkRemovalKeeperJournal{record: record}
	leaves := journal.releaseLeaves()
	leaves[apkRemovalArchivalOnlyLeaf] = apkRemovalReleaseLeaf{apkTransitionDigest(markerRaw), apkRemovalManagerReceiptLimit}
	leaves["original.snapshot"] = apkRemovalReleaseLeaf{record.Plan.SnapshotSHA256, apkRemovalSnapshotLimit}
	leaves[apkRemovalHostLeaf] = apkRemovalReleaseLeaf{record.OriginalHostSHA256, apkRemovalHostLimit}
	leaves[apkRemovalDormantServicesLeaf] = apkRemovalReleaseLeaf{record.OriginalDormantServicesSHA256, apkRemovalDormantServicesLimit}
	leaves["original.json"] = apkRemovalReleaseLeaf{digest, apkRemovalManagerReceiptLimit}
	prepared := apkRemovalArchivalProducerPrepared{Schema: apkRemovalArchivalProducerSchema, IntentSHA256: marker.IntentSHA256, CandidateSHA256: digest, OriginalPayloadSHA256: record.OriginalPayloadSHA256, CleanupRequired: true}
	for name, leaf := range leaves {
		prepared.OriginalLeaves = append(prepared.OriginalLeaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: leaf.digest})
	}
	sort.Slice(prepared.OriginalLeaves, func(i, j int) bool { return prepared.OriginalLeaves[i].Name < prepared.OriginalLeaves[j].Name })
	preparedRaw, err := apkExecutionJSON(prepared)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	first := apkRemovalWitnessReceipt{
		Schema: apkRemovalWitnessReceiptSchema, Transaction: "attempt-" + strings.Repeat("a", 64), Operation: "intent", Challenge: apkTransitionDigest([]byte("intent challenge")), Sequence: 1,
		PlanSHA256: plan, CandidateSHA256: digest, BootID: record.Plan.Original.BootID,
		Outside: outside, Supervisor: record.Plan.Supervisor, Keeper: record.Keeper, Native: record.Plan.Native, Helper: record.Helper,
		Intent: &apkRemovalWitnessIntentRequest{Candidate: candidate, ProducerIntent: intentRaw, ProducerPrepared: preparedRaw}, RecoveryRequired: true,
	}
	second := first
	second.Intent, second.Operation, second.Challenge, second.Sequence, second.Phase = nil, "commit", apkTransitionDigest([]byte("commit challenge")), 2, []byte("Exact inert preparation phase\n")
	firstRaw, _ := apkExecutionJSON(first)
	second.PreviousSHA256 = apkTransitionDigest(firstRaw)
	receipts := []apkRemovalWitnessReceipt{first, second}
	return receipts, apkRemovalWitnessFixtureHeads(t, receipts)
}

func apkRemovalWitnessFixtureHeads(t *testing.T, receipts []apkRemovalWitnessReceipt) []apkRemovalWitnessHead {
	t.Helper()
	var heads []apkRemovalWitnessHead
	for _, receipt := range receipts {
		raw, err := apkExecutionJSON(receipt)
		if err != nil {
			t.Fatal(err)
		}
		heads = append(heads, apkRemovalWitnessHead{Schema: apkRemovalWitnessHeadSchema, Transaction: receipt.Transaction, Sequence: receipt.Sequence, PreviousSHA256: receipt.PreviousSHA256, ReceiptSHA256: apkTransitionDigest(raw)})
	}
	return heads
}

func apkRemovalWitnessFixtureFiles(t *testing.T, receipts []apkRemovalWitnessReceipt, heads []apkRemovalWitnessHead) (host, root string) {
	t.Helper()
	host = t.TempDir()
	root = filepath.Join(host, strings.TrimPrefix(apkRemovalWitnessRoot, "/"))
	transaction := filepath.Join(root, receipts[0].Transaction)
	if err := os.MkdirAll(transaction, 0700); err != nil {
		t.Fatal(err)
	}
	var headRaw []byte
	for i, receipt := range receipts {
		raw, err := apkExecutionJSON(receipt)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(transaction, apkRemovalWitnessReceiptName(uint64(i+1))), raw, 0400); err != nil {
			t.Fatal(err)
		}
	}
	for _, head := range heads {
		raw, err := apkExecutionJSON(head)
		if err != nil {
			t.Fatal(err)
		}
		headRaw = append(headRaw, raw...)
	}
	if err := os.WriteFile(filepath.Join(root, apkRemovalWitnessHeadName), headRaw, 0400); err != nil {
		t.Fatal(err)
	}
	return host, root
}

func TestAPKRemovalWitnessDiscoveryPreservesEvidenceAndNeverGrantsAuthority(t *testing.T) {
	receipts, heads := apkRemovalWitnessEvidenceFixture(t)
	host, root := apkRemovalWitnessFixtureFiles(t, receipts, heads)
	before, err := readSystemTestFileAt(root, apkRemovalWitnessHeadName)
	if err != nil {
		t.Fatal(err)
	}
	review, err := inspectAPKRemovalWitnessAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	if review.State != "preparation-commit-recorded" || review.Sequence != 2 || !review.PreparationCommitRecorded || !review.RecoveryRequired || !review.ManagerNameCleanupRequired || review.OriginalFamilyClosureRecorded || review.MutationAuthorized || review.RecoveryAuthorized || review.HookAcknowledgmentAuthorized {
		t.Fatal("fixed witness discovery granted unsupported authority or lost debt")
	}
	after, err := readSystemTestFileAt(root, apkRemovalWitnessHeadName)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("read-only discovery changed the checkpoint", err)
	}
	if review.HeadSHA256 != apkTransitionDigest(before) || review.ReceiptSHA256 != heads[1].ReceiptSHA256 {
		t.Fatal("discovery did not retain both independent durable bindings")
	}
}

func TestAPKRemovalWitnessDiscoveryRefusesTruncationAndNamespaceSubstitution(t *testing.T) {
	receipts, heads := apkRemovalWitnessEvidenceFixture(t)
	for _, kind := range []string{"receipt-tail-removed", "checkpoint-tail-removed", "partial-checkpoint", "pending-receipt", "extra-receipt", "head-symlink", "head-hardlink", "wrong-transaction", "foreign-root-member", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host, root := apkRemovalWitnessFixtureFiles(t, receipts, heads)
			headPath := filepath.Join(root, apkRemovalWitnessHeadName)
			transaction := filepath.Join(root, receipts[0].Transaction)
			ctx := t.Context()
			var err error
			switch kind {
			case "receipt-tail-removed":
				err = os.Remove(filepath.Join(transaction, apkRemovalWitnessReceiptName(2)))
			case "checkpoint-tail-removed":
				var raw []byte
				raw, err = apkExecutionJSON(heads[0])
				if err == nil {
					err = os.Chmod(headPath, 0600)
				}
				if err == nil {
					err = os.WriteFile(headPath, raw, 0600)
				}
				if err == nil {
					err = os.Chmod(headPath, 0400)
				}
			case "partial-checkpoint":
				var file *os.File
				err = os.Chmod(headPath, 0600)
				if err == nil {
					file, err = openSystemTestFileAt(root, apkRemovalWitnessHeadName, os.O_WRONLY|os.O_APPEND, 0)
				}
				if err == nil {
					_, err = file.WriteString("{\"schema\":")
					if closeErr := file.Close(); err == nil {
						err = closeErr
					}
				}
				if err == nil {
					err = os.Chmod(headPath, 0400)
				}
			case "pending-receipt":
				err = os.WriteFile(filepath.Join(transaction, ".00000000000000000003.json.pending"), []byte("pending\n"), 0600)
			case "extra-receipt":
				err = os.WriteFile(filepath.Join(transaction, apkRemovalWitnessReceiptName(3)), []byte("uncommitted\n"), 0400)
			case "head-symlink":
				err = os.Rename(headPath, headPath+".saved")
				if err == nil {
					err = os.Symlink(headPath+".saved", headPath)
				}
			case "head-hardlink":
				err = os.Link(headPath, filepath.Join(t.TempDir(), "head-copy"))
			case "wrong-transaction":
				err = os.Rename(transaction, filepath.Join(root, "attempt-"+strings.Repeat("b", 64)))
			case "foreign-root-member":
				err = os.WriteFile(filepath.Join(root, "administrator-file"), []byte("preserve\n"), 0400)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if review, err := inspectAPKRemovalWitnessAt(ctx, host); err == nil || review != nil {
				t.Fatal("ambiguous fixed witness was accepted", kind)
			}
			if kind == "foreign-root-member" {
				raw, err := readSystemTestFileAt(root, "administrator-file")
				if err != nil || string(raw) != "preserve\n" {
					t.Fatal("discovery damaged unrelated state", err)
				}
			}
		})
	}
}

func TestAPKRemovalWitnessReceiptReplayAndAuthorityRefusal(t *testing.T) {
	original, _ := apkRemovalWitnessEvidenceFixture(t)
	for _, kind := range []string{"duplicate-challenge", "sequence-gap", "wrong-previous", "source-change", "mutation-authority", "recovery-authority", "hook-authority", "old-schema", "late-intent", "missing-phase", "second-commit"} {
		t.Run(kind, func(t *testing.T) {
			receipts := append([]apkRemovalWitnessReceipt(nil), original...)
			switch kind {
			case "duplicate-challenge":
				receipts[1].Challenge = receipts[0].Challenge
			case "sequence-gap":
				receipts[1].Sequence = 3
			case "wrong-previous":
				receipts[1].PreviousSHA256 = strings.Repeat("c", 64)
			case "source-change":
				receipts[1].CandidateSHA256 = strings.Repeat("c", 64)
			case "mutation-authority":
				receipts[1].MutationAuthorized = true
			case "recovery-authority":
				receipts[1].RecoveryAuthorized = true
			case "hook-authority":
				receipts[1].HookAcknowledgmentAuthorized = true
			case "old-schema":
				receipts[1].Schema = apkRemovalKeeperDormantJournalSchema
			case "late-intent":
				receipts[1].Intent = cloneAPKRemovalWitnessIntent(receipts[0].Intent)
			case "missing-phase":
				receipts[1].Phase = nil
			case "second-commit":
				third := receipts[1]
				previous, _ := apkExecutionJSON(receipts[1])
				third.Sequence, third.PreviousSHA256, third.Challenge = 3, apkTransitionDigest(previous), apkTransitionDigest([]byte("third challenge"))
				receipts = append(receipts, third)
			}
			if review, err := validateAPKRemovalWitnessReceipts(receipts, apkRemovalWitnessFixtureHeads(t, receipts)); err == nil || review != nil {
				t.Fatal("invalid receipt chain was promoted", kind)
			}
		})
	}
}

func TestAPKRemovalWitnessHandleCannotUseCopiedEvidenceAsLiveOwner(t *testing.T) {
	w := &apkRemovalWitness{}
	if _, err := w.Handle(t.Context(), nil, apkRemovalWitnessRequest{Schema: apkRemovalWitnessRequestSchema, Operation: "commit"}); err == nil {
		t.Fatal("evidence-only witness constructed live authority")
	}
	if !w.failed {
		t.Fatal("refused witness did not retain its failed state")
	}
}

func TestAPKRemovalWitnessRootCreationIsExclusiveAndDiscoveryDoesNotProvision(t *testing.T) {
	host := t.TempDir()
	parent := filepath.Join(host, "var/backups")
	root := filepath.Join(host, strings.TrimPrefix(apkRemovalWitnessRoot, "/"))
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if store, err := openAPKRemovalWitnessStore(t.Context(), host); err == nil || store != nil {
		t.Fatal("read-only discovery accepted a missing witness root")
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("read-only discovery created the witness root", err)
	}
	store, err := createAPKRemovalWitnessStore(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(root)
	if err != nil || before.Mode() != os.ModeDir|0700 {
		t.Fatal("exclusive root was not private", err)
	}
	if store, err := createAPKRemovalWitnessStore(t.Context(), host); err == nil || store != nil {
		t.Fatal("a new transaction adopted an existing empty witness root")
	}
	after, err := os.Lstat(root)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatal("refused second creation changed the original root", err)
	}
}

func TestAPKRemovalWitnessRootCreationRefusesUnsafeAncestryWithoutRepair(t *testing.T) {
	for _, kind := range []string{"missing-parent", "writable-parent", "existing-root", "root-symlink", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			parent := filepath.Join(host, "var/backups")
			root := filepath.Join(host, strings.TrimPrefix(apkRemovalWitnessRoot, "/"))
			ctx := t.Context()
			if kind != "missing-parent" {
				if err := os.MkdirAll(parent, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "writable-parent":
				if err := chmodSystemTestPathAt(host, "var/backups", 0777); err != nil {
					t.Fatal(err)
				}
			case "existing-root":
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "administrator-file"), []byte("preserve\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "root-symlink":
				if err := os.Symlink(t.TempDir(), root); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if store, err := createAPKRemovalWitnessStore(ctx, host); err == nil || store != nil {
				t.Fatal("unsafe witness creation was accepted", kind)
			}
			switch kind {
			case "existing-root":
				raw, err := readSystemTestFileAt(root, "administrator-file")
				if err != nil || string(raw) != "preserve\n" {
					t.Fatal("refused creation damaged unrelated state", err)
				}
			case "root-symlink":
				info, err := os.Lstat(root)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("refused creation replaced the foreign link", err)
				}
			default:
				if _, err := os.Lstat(root); !os.IsNotExist(err) {
					t.Fatal("refused creation provisioned a witness root", err)
				}
			}
		})
	}
}
