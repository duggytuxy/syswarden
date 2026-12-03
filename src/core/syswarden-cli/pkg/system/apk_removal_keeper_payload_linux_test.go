//go:build linux

package system

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func apkKeeperPayloadFixture(t *testing.T, name string) (string, *apkRemovalKeeperJournal) {
	t.Helper()
	host, _, _, _ := originalRuntimeFixture(t, true)
	if err := os.MkdirAll(filepath.Join(host, "var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openAPKRemovalStore(t.Context(), host, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	proposal, err := captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(proposal)
	if err != nil {
		t.Fatal(err)
	}
	record, snapshot := apkKeeperJournalFixture(t, name)
	record.Schema = apkRemovalKeeperPayloadJournalSchema
	record.OriginalPayload = proposal
	record.OriginalPayloadSHA256 = apkTransitionDigest(raw)
	encoded, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	j, err := createAPKRemovalKeeperJournalAt(t.Context(), host, filepath.Join(store.paths[3], apkTransitionDigest(encoded)), record, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return host, j
}

func TestAPKRemovalKeeperPayloadSurvivesInstalledRuntimeLoss(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			host, j := apkKeeperPayloadFixture(t, name)
			original, err := os.ReadFile(filepath.Join(j.path, "original.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = j.payload.RevalidateSource(t.Context()); err != nil {
				t.Fatal(err)
			}
			// Only this inert temporary fixture is removed. Recovery reads the separately
			// retained bytes and never recreates an installed runtime or clears debt.
			if err = os.RemoveAll(filepath.Join(host, "opt/syswarden")); err != nil {
				t.Fatal(err)
			}
			if err = j.payload.RevalidateSource(t.Context()); err == nil {
				t.Fatal("missing installed source accepted")
			}
			if err = j.Revalidate(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, j.digest)
				if err != nil || review == nil {
					t.Fatal("durable inspection failed", err)
				}
				if !review.RuntimePayloadRetained || review.RuntimePayloadSHA256 != j.record.OriginalPayload.PayloadSHA256 || !review.RecoveryRequired || review.MutationAuthorized {
					t.Fatal("runtime inspection changed authority", review)
				}
			}
			if _, err = os.Lstat(filepath.Join(host, "opt/syswarden")); !os.IsNotExist(err) {
				t.Fatal("inspection restored the installed payload", err)
			}
			after, err := os.ReadFile(filepath.Join(j.path, "original.json"))
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("inspection rewrote original evidence", err)
			}
		})
	}
}

func TestAPKRemovalKeeperPayloadRejectsIncompleteOrChangedCustody(t *testing.T) {
	for _, kind := range []string{"missing-runtime", "missing-receipt", "changed-runtime", "same-byte-replacement", "hardlink", "symlink", "unexpected", "pending", "mode", "extra-runtime", "authority"} {
		t.Run(kind, func(t *testing.T) {
			host, j := apkKeeperPayloadFixture(t, "syswarden-base")
			execution := filepath.Join(j.path, apkRemovalKeeperPayloadDirectory)
			file := filepath.Join(execution, "original-runtime/bin/syswarden-core")
			var err error
			switch kind {
			case "missing-runtime":
				err = os.Remove(file)
			case "missing-receipt":
				err = os.Remove(filepath.Join(execution, "original-runtime.json"))
			case "changed-runtime":
				err = writeSystemTestFileAt(execution, "original-runtime/bin/syswarden-core", []byte("changed inert executable\n"), 0600)
			case "same-byte-replacement":
				var raw []byte
				raw, err = readSystemTestFileAt(execution, "original-runtime/bin/syswarden-core")
				if err == nil {
					err = os.Rename(file, file+".saved")
				}
				if err == nil {
					err = writeSystemTestFileAt(execution, "original-runtime/bin/syswarden-core", raw, 0750)
				}
				if err == nil {
					err = os.Remove(file + ".saved")
				}
			case "hardlink":
				err = os.Link(file, filepath.Join(t.TempDir(), "linked"))
			case "symlink":
				err = os.Rename(execution, execution+".saved")
				if err == nil {
					err = os.Symlink(execution+".saved", execution)
				}
			case "unexpected", "pending":
				err = os.WriteFile(filepath.Join(execution, map[string]string{"unexpected": "complete.json", "pending": ".runtime.pending"}[kind]), []byte("{}\n"), 0600)
			case "mode":
				err = chmodSystemTestPathAt(j.path, apkRemovalKeeperPayloadDirectory, 0755)
			case "extra-runtime":
				err = os.WriteFile(filepath.Join(execution, "original-runtime/admin.json"), []byte("{}\n"), 0600)
			case "authority":
				var raw []byte
				raw, err = readSystemTestFileAt(execution, "original-runtime.json")
				if err == nil {
					if !bytes.Contains(raw, []byte(`"recovery_authorized":false`)) {
						t.Fatal("authority control did not find its input")
					}
					err = writeSystemTestFileAt(execution, "original-runtime.json", bytes.Replace(raw, []byte(`"recovery_authorized":false`), []byte(`"recovery_authorized":true`), 1), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = j.Revalidate(t.Context()); err == nil {
				t.Fatal("changed held runtime admitted")
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			if review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, j.digest); err == nil || review != nil {
				t.Fatal("changed durable runtime admitted", review, err)
			}
		})
	}
}

func TestAPKRemovalKeeperPayloadRecordVersionBoundary(t *testing.T) {
	_, j := apkKeeperPayloadFixture(t, "syswarden")
	for _, kind := range []string{"legacy-with-payload", "v2-without-payload", "digest", "unknown-schema"} {
		t.Run(kind, func(t *testing.T) {
			r := j.record
			switch kind {
			case "legacy-with-payload":
				r.Schema = apkRemovalKeeperJournalSchema
			case "v2-without-payload":
				r.OriginalPayload = nil
			case "digest":
				r.OriginalPayloadSHA256 = strings.Repeat("f", 64)
			case "unknown-schema":
				r.Schema = "unknown"
			}
			if err := validateAPKRemovalKeeperJournalRecord(r); err == nil {
				t.Fatal("ambiguous runtime record accepted")
			}
		})
	}
	legacy, _ := apkKeeperJournalFixture(t, "syswarden")
	raw, err := apkExecutionJSON(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("original_payload")) {
		t.Fatal("legacy canonical bytes gained new fields")
	}
}

func TestAPKRemovalKeeperPayloadFailedCopyRetainsDebt(t *testing.T) {
	host, j := apkKeeperPayloadFixture(t, "syswarden")
	record := j.record
	snapshot, err := j.originalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err = os.Remove(filepath.Join(host, "opt/syswarden/bin/syswarden-core")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(j.path), "partial")
	if failed, err := createAPKRemovalKeeperJournalAt(t.Context(), host, path, record, snapshot); err == nil || failed != nil {
		t.Fatal("missing source admitted")
	}
	for _, name := range []string{"original.json", "original.snapshot", apkRemovalKeeperPayloadDirectory} {
		if _, err = os.Lstat(filepath.Join(path, name)); err != nil {
			t.Fatal("failed copy discarded original evidence", err)
		}
	}
	if reopened, err := reopenAPKRemovalKeeperJournal(t.Context(), path, j.digest); err == nil || reopened != nil {
		t.Fatal("partial runtime reopened")
	}
	if retry, err := createAPKRemovalKeeperJournalAt(t.Context(), host, path, record, snapshot); err == nil || retry != nil {
		t.Fatal("failed copy replayed")
	}
}
