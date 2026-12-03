//go:build linux && amd64

package system

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKRemovalArchivalProducerNeverReopensAsRecoveryJournal(t *testing.T) {
	for _, change := range []string{"complete-marked", "same-path-marker-removed", "snapshot-only", "relocated-marker-retained"} {
		t.Run(change, func(t *testing.T) {
			store, receiptPath, source := apkArchivalProducerFixture(t)
			p, err := beginAPKRemovalArchivalProducer(t.Context(), store, receiptPath, source.recordRaw, source.manager)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.retainOriginal(t.Context(), source); err != nil {
				t.Fatal(err)
			}
			if err := p.recordPrepared(t.Context()); err != nil {
				t.Fatal(err)
			}
			path := p.original.path
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "same-path-marker-removed":
				if err := os.Remove(filepath.Join(path, apkRemovalArchivalOnlyLeaf)); err != nil {
					t.Fatal(err)
				}
			case "snapshot-only":
				partial := filepath.Join(t.TempDir(), apkRemovalArchivalProducerPrefix+source.recordSHA256, "original")
				if err := os.MkdirAll(partial, 0700); err != nil {
					t.Fatal(err)
				}
				raw, err := readSystemTestFileAt(path, "original.snapshot")
				if err != nil {
					t.Fatal(err)
				}
				if err := writeSystemTestFileAt(partial, "original.snapshot", raw, 0400); err != nil {
					t.Fatal(err)
				}
				path = partial
			case "relocated-marker-retained":
				relocated := filepath.Join(t.TempDir(), "ordinary-path")
				if err := os.Rename(path, relocated); err != nil {
					t.Fatal(err)
				}
				path = relocated
			}
			journal, err := reopenAPKRemovalKeeperJournal(t.Context(), path, source.recordSHA256)
			if err == nil || journal != nil {
				if journal != nil {
					_ = journal.Close()
				}
				t.Fatal("archival bytes became ordinary recovery custody", err)
			}
			if change != "relocated-marker-retained" && !strings.Contains(err.Error(), "archival producer bytes") {
				t.Fatal("reserved archive did not refuse at its explicit path boundary", err)
			}
			if change == "relocated-marker-retained" && !strings.Contains(err.Error(), "inventory") {
				t.Fatal("archival marker was not rejected by the old format", err)
			}
		})
	}
}

func TestAPKRemovalPublicReadersRefuseSelectedArchivalDebt(t *testing.T) {
	_, source, owner := apkManagerReceiptFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	binding := owner.ReceiptBinding()
	for _, kind := range []string{"empty", "candidate-only", "intent-only", "partial-original", "file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			host, attempt, digest := apkManagerInspectionCopy(t, source, binding, 7)
			producer := filepath.Join(filepath.Dir(attempt), apkRemovalArchivalProducerPrefix+digest)
			if kind == "file" {
				if err := os.WriteFile(producer, []byte("administrator"), 0400); err != nil {
					t.Fatal(err)
				}
			} else if kind == "symlink" {
				if err := os.Symlink(t.TempDir(), producer); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(producer, 0700); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "candidate-only":
					if err := os.WriteFile(filepath.Join(producer, "candidate.json"), []byte("{}\n"), 0400); err != nil {
						t.Fatal(err)
					}
				case "intent-only":
					if err := os.WriteFile(filepath.Join(producer, "intent.json"), []byte("{}\n"), 0400); err != nil {
						t.Fatal(err)
					}
				case "partial-original":
					if err := os.Mkdir(filepath.Join(producer, "original"), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(producer, "original", ".original.snapshot.pending"), []byte("partial"), 0400); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, err := os.Lstat(producer)
			if err != nil {
				t.Fatal(err)
			}
			if r, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest); err == nil || r != nil || !strings.Contains(err.Error(), "archival producer debt") {
				t.Fatal("manager inspection ignored selected archival debt", err)
			}
			if r, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, digest, nil); err == nil || r != nil || !strings.Contains(err.Error(), "archival producer debt") {
				t.Fatal("original inspection ignored selected archival debt", err)
			}
			after, err := os.Lstat(producer)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("read-only refusal changed archival entry", err)
			}
		})
	}
}

func TestAPKRemovalPublicReadersPreserveUnrelatedExistingDebt(t *testing.T) {
	_, source, owner := apkManagerReceiptFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	host, attempt, digest := apkManagerInspectionCopy(t, source, owner.ReceiptBinding(), 7)
	other := filepath.Join(filepath.Dir(attempt), apkRemovalArchivalProducerPrefix+apkTransitionDigest([]byte("other original")))
	if err := os.WriteFile(other, []byte("unrelated archival debt"), 0400); err != nil {
		t.Fatal(err)
	}
	if r, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest); err != nil || r == nil || r.MutationAuthorized || r.RecoveryAuthorized {
		t.Fatal("unrelated debt changed existing read-only scope", err)
	}
	if raw, err := readSystemTestFileAt(host, systemFixtureRelative(t, host, other)); err != nil || string(raw) != "unrelated archival debt" {
		t.Fatal("inspection modified unrelated debt", err)
	}
	originalHost, journal, original := apkKeeperReleaseCreate(t, "syswarden-base")
	originalDigest := journal.digest
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	other = filepath.Join(filepath.Dir(journal.path), apkRemovalArchivalProducerPrefix+apkTransitionDigest([]byte("another original")))
	expected := []byte("retained foreign bytes")
	if err := os.WriteFile(other, expected, 0400); err != nil {
		t.Fatal(err)
	}
	if r, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), originalHost, originalDigest, original.keys); err != nil || r == nil || r.MutationAuthorized {
		t.Fatal("unrelated debt changed existing original inspection", err)
	}
	if raw, err := readSystemTestFileAt(originalHost, systemFixtureRelative(t, originalHost, other)); err != nil || !bytes.Equal(raw, expected) {
		t.Fatal("original inspection modified unrelated debt", err)
	}
}
