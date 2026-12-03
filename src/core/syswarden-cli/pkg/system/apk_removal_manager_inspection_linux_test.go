//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func apkManagerInspectionCopy(t *testing.T, source string, binding apkRemovalManagerReceiptBinding, count int) (string, string, string) {
	t.Helper()
	host := t.TempDir()
	store := filepath.Join(host, config.APKRemovalRecoveryRoot)
	if err := mkdirAllSystemTestAt(host, systemFixtureRelative(t, host, filepath.Dir(store)), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	digest := binding.Leaves[0].SHA256
	attempt := filepath.Join(store, "manager-"+digest)
	if err := os.Mkdir(attempt, 0700); err != nil {
		t.Fatal(err)
	}
	for _, leaf := range binding.Leaves[:count] {
		raw, err := readSystemTestFileAt(source, leaf.Name)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeSystemTestFileAt(attempt, leaf.Name, raw, 0400); err != nil {
			t.Fatal(err)
		}
	}
	return host, attempt, digest
}

func apkManagerInspectionBytes(t *testing.T, attempt string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(attempt)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]string{}
	for _, entry := range entries {
		raw, err := readSystemTestFileAt(attempt, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		result[entry.Name()] = string(raw)
	}
	return result
}

func TestAPKRemovalManagerInspectionReportsOnlyIncompleteRecordedPrefixes(t *testing.T) {
	_, source, owner := apkManagerReceiptFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	binding := owner.ReceiptBinding()
	states := []string{"attempt-directory-only", "candidate-only", "intent-only", "acquisition-recorded", "acquisition-recorded", "acquisition-recorded", "acquisition-recorded", "released-retained-recorded"}
	for count, state := range states {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			host, attempt, digest := apkManagerInspectionCopy(t, source, binding, count)
			before := apkManagerInspectionBytes(t, attempt)
			review, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest)
			if err != nil {
				t.Fatal(err)
			}
			if review.Schema != "syswarden-apk-removal-manager-review/v1" || review.CandidateSHA256 != digest || review.State != state || !review.RecoveryRequired || review.MutationAuthorized || review.RecoveryAuthorized || review.LiveCustody || review.ConsumerExclusion || review.TailIndependentlyAuthenticated || review.OriginalReleaseAuthenticated || review.CandidateObserved != (count > 0) || review.IntentObserved != (count > 1) || review.OwnerDescriptorClosureRecorded != (count == 7) {
				t.Fatal("retained prefix acquired unsupported meaning", review)
			}
			created, acquired := 0, 0
			if count >= 3 {
				created++
			}
			if count >= 4 {
				acquired++
			}
			if count >= 5 {
				created++
			}
			if count >= 6 {
				acquired++
			}
			if review.CreatedReceipts != created || review.AcquiredReceipts != acquired {
				t.Fatal("receipt counts differ", review)
			}
			if !reflect.DeepEqual(before, apkManagerInspectionBytes(t, attempt)) {
				t.Fatal("inspection mutated retained evidence")
			}
			retained, err := os.ReadDir(filepath.Join(host, config.APKRemovalRecoveryRoot))
			if err != nil || len(retained) != 1 || retained[0].Name() != "manager-"+digest {
				t.Fatal("inspection removed or replaced the retained debt entry", err)
			}
		})
	}
}

func TestAPKRemovalManagerInspectionRejectsUnknownMalformedAndSwappedEvidence(t *testing.T) {
	_, source, owner := apkManagerReceiptFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	binding := owner.ReceiptBinding()
	for _, kind := range []string{"unknown", "missing-candidate", "missing-intent", "phase-gap", "swapped", "malformed", "partial", "noncanonical", "unknown-field", "recovery-authority", "false-cleanup", "wrong-candidate", "wrong-tail", "legacy-schema", "symlink", "hardlink", "writable", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			host, attempt, digest := apkManagerInspectionCopy(t, source, binding, 7)
			leaf := filepath.Join(attempt, "syswarden-core.acquired.json")
			raw, err := readSystemTestFileAt(attempt, "syswarden-core.acquired.json")
			if err != nil {
				t.Fatal(err)
			}
			replace := func(path string, content []byte) {
				t.Helper()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := writeSystemTestFileAt(attempt, systemFixtureRelative(t, attempt, path), content, 0400); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "unknown":
				err = os.WriteFile(filepath.Join(attempt, "unrecognized.json"), []byte("{}"), 0400)
			case "missing-candidate":
				err = os.Remove(filepath.Join(attempt, "candidate.json"))
			case "missing-intent":
				err = os.Remove(filepath.Join(attempt, "intent.json"))
			case "phase-gap":
				err = os.Remove(filepath.Join(attempt, "syswarden-core.created.json"))
			case "swapped":
				other, readErr := readSystemTestFileAt(attempt, "syswarden-firewall.acquired.json")
				if readErr != nil {
					t.Fatal(readErr)
				}
				replace(leaf, other)
			case "malformed":
				replace(leaf, []byte("{"))
			case "partial":
				replace(leaf, raw[:len(raw)/2])
			case "noncanonical":
				replace(leaf, append(raw, '\n'))
			case "unknown-field":
				replace(leaf, bytes.Replace(raw, []byte(`"schema":`), []byte(`"unexpected":true,"schema":`), 1))
			case "recovery-authority":
				replace(leaf, bytes.Replace(raw, []byte(`"recovery_authorized":false`), []byte(`"recovery_authorized":true`), 1))
			case "false-cleanup":
				replace(leaf, bytes.Replace(raw, []byte(`"cleanup_required":true`), []byte(`"cleanup_required":false`), 1))
			case "wrong-candidate":
				newDigest := strings.Repeat("f", 64)
				err = os.Rename(attempt, filepath.Join(filepath.Dir(attempt), "manager-"+newDigest))
				digest = newDigest
			case "wrong-tail":
				var receipt apkRemovalManagerReceipt
				if e := decodeAPKTransitionJSON(raw, &receipt); e != nil {
					t.Fatal(e)
				}
				receipt.PreviousSHA256 = strings.Repeat("e", 64)
				changed, e := apkExecutionJSON(receipt)
				if e != nil {
					t.Fatal(e)
				}
				replace(leaf, changed)
			case "legacy-schema":
				intentPath := filepath.Join(attempt, "intent.json")
				intent, e := readSystemTestFileAt(attempt, "intent.json")
				if e != nil {
					t.Fatal(e)
				}
				replace(intentPath, bytes.Replace(intent, []byte(apkRemovalManagerReceiptSchema), []byte(apkRemovalKeeperDormantJournalSchema), 1))
			case "symlink":
				if e := os.Remove(leaf); e != nil {
					t.Fatal(e)
				}
				err = os.Symlink(filepath.Join(source, "syswarden-core.acquired.json"), leaf)
			case "hardlink":
				err = os.Link(leaf, filepath.Join(t.TempDir(), "second-link"))
			case "writable":
				err = os.Chmod(leaf, 0600)
			case "oversized":
				replace(leaf, bytes.Repeat([]byte("x"), apkRemovalManagerReceiptLimit+1))
			}
			if err != nil {
				t.Fatal(err)
			}
			if review, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest); err == nil || review != nil {
				t.Fatal("unsafe evidence produced a public review", kind, review, err)
			}
		})
	}
}

func TestAPKRemovalManagerInspectionRetainsOriginalDescriptorsAndNamespace(t *testing.T) {
	_, source, owner := apkManagerReceiptFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"same-byte-replacement", "unknown-after-read", "directory-replacement", "canceled", "writer-held"} {
		t.Run(kind, func(t *testing.T) {
			host, attempt, digest := apkManagerInspectionCopy(t, source, owner.ReceiptBinding(), 7)
			journal, err := openAPKRemovalKeeperJournalDirectory(t.Context(), attempt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			if kind == "writer-held" {
				if review, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest); err == nil || review != nil {
					t.Fatal("inspection bypassed writer custody", err)
				}
				return
			}
			if _, err := inspectAPKRemovalManagerPreparationBytes(t.Context(), journal, digest); err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			switch kind {
			case "same-byte-replacement":
				leaf := filepath.Join(attempt, "intent.json")
				raw, e := readSystemTestFileAt(attempt, "intent.json")
				if e != nil {
					t.Fatal(e)
				}
				if e := os.Remove(leaf); e != nil {
					t.Fatal(e)
				}
				err = writeSystemTestFileAt(attempt, "intent.json", raw, 0400)
			case "unknown-after-read":
				err = os.WriteFile(filepath.Join(attempt, "unexpected"), []byte("{}"), 0400)
			case "directory-replacement":
				if e := os.Rename(attempt, attempt+".retained"); e != nil {
					t.Fatal(e)
				}
				err = os.Mkdir(attempt, 0700)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.Revalidate(ctx); err == nil {
				t.Fatal("retained inspection accepted changed evidence")
			}
		})
	}
}

func TestAPKRemovalManagerInspectionMissingStoreAndInvalidSelectorNeverProvision(t *testing.T) {
	host := t.TempDir()
	for _, digest := range []string{"", "../attempt", strings.Repeat("A", 64), strings.Repeat("a", 64)} {
		if review, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest); err == nil || review != nil {
			t.Fatal("missing store or invalid selector was admitted")
		}
	}
	entries, err := os.ReadDir(host)
	if err != nil || len(entries) != 0 {
		t.Fatal("inspection provisioned a namespace", err)
	}
}

func TestAPKRemovalManagerInspectionRecordsEarlyReleaseWithoutCleanupAuthority(t *testing.T) {
	_, source, owner := apkManagerReceiptFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	binding := owner.ReceiptBinding()
	for _, count := range []int{3, 4, 5} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			host, attempt, digest := apkManagerInspectionCopy(t, source, binding, count)
			var mutexes []apkRemovalManagerMutexRecord
			for i := 2; i < count; i++ {
				raw, err := readSystemTestFileAt(source, binding.Leaves[i].Name)
				if err != nil {
					t.Fatal(err)
				}
				var receipt apkRemovalManagerReceipt
				if err := decodeAPKTransitionJSON(raw, &receipt); err != nil {
					t.Fatal(err)
				}
				if receipt.Kind == "created" {
					mutexes = append(mutexes, receipt.Mutexes[0])
				} else {
					mutexes[len(mutexes)-1] = receipt.Mutexes[0]
				}
			}
			receipt := apkRemovalManagerReceipt{Schema: apkRemovalManagerReceiptSchema, IntentSHA256: binding.Leaves[1].SHA256, PreviousSHA256: binding.Leaves[count-1].SHA256, Kind: "released-retained", Mutexes: mutexes, OwnerDescriptorsClosed: true, CleanupRequired: true}
			raw, err := apkExecutionJSON(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(attempt, "released-retained.json"), raw, 0400); err != nil {
				t.Fatal(err)
			}
			review, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest)
			if err != nil || review == nil || review.State != "released-retained-recorded" || !review.OwnerDescriptorClosureRecorded || !review.RecoveryRequired || review.TailIndependentlyAuthenticated || review.MutationAuthorized {
				t.Fatal("early retained release was misclassified", review, err)
			}
		})
	}
}
