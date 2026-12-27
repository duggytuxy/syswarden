//go:build linux && amd64

package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	contracts "syswarden-core/contracts/v5"
)

func currentWindowTrust(f recoveryFixture) contracts.JournalExportContext {
	return contracts.JournalExportContext{Source: contracts.JournalCheckpointContext{Anchor: f.expected, Authority: f.authority},
		ExpectedNext: f.next, MaxBytes: testLimits().MaxBytes, MaxFrames: testLimits().MaxFrames}
}

func TestCustodiedAnchorIdentityAcrossReads(t *testing.T) {
	if (CustodiedWindow{}).WatchAnchor() != nil {
		t.Fatal("missing directory produced a continuity check")
	}
	for _, change := range []string{"copy", "directory", "link", "missing"} {
		t.Run(change, func(t *testing.T) {
			f, b := custodyFixture(t, 2)
			if _, err := custodyCommit(f, b); err != nil {
				t.Fatal(err)
			}
			source := CustodiedWindow{Custody: b, AnchorDirectory: f.anchor}
			trust := currentWindowTrust(f)
			unchanged := source.WatchAnchor()
			if unchanged == nil || source.CheckHead(trust) != nil || !unchanged() {
				t.Fatal("a locked read invalidated the continuity check")
			}
			root, err := os.OpenRoot(f.anchorPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			data, err := root.ReadFile(anchorName)
			if err != nil {
				t.Fatal(err)
			}
			if change == "directory" {
				err = root.Mkdir("unrelated", 0700)
			} else {
				if err = root.Rename(anchorName, "retained"); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "copy":
					err = root.WriteFile(anchorName, data, 0600)
				case "link":
					err = root.Symlink("retained", anchorName)
				}
			}
			if err != nil || unchanged() {
				t.Fatal("missed a continuity file or directory change", err)
			}
			if change == "link" || change == "missing" {
				if source.WatchAnchor() != nil {
					t.Fatal("accepted a link or missing ledger")
				}
			} else if err := source.CheckHead(trust); err != nil {
				t.Fatal("fixture changed the committed head", err)
			}
			if change != "directory" {
				if saved, err := root.ReadFile("retained"); err != nil || !bytes.Equal(saved, data) {
					t.Fatal("original ledger changed", err)
				}
			}
		})
	}
}

func refuseCurrentWindow(t *testing.T, w CustodiedWindow, f recoveryFixture, trust contracts.JournalExportContext, want error) {
	t.Helper()
	got, digest, err := w.ReadBoundWindow(f.journal, testName, trust)
	if err == nil || want != nil && !errors.Is(err, want) || digest != "" || !reflect.DeepEqual(got, PublishedWindow{}) {
		t.Fatal("uncommitted or disputed publication released a window", err)
	}
}

func TestCustodiedWindowRequiresLatestCommitAfterRestart(t *testing.T) {
	f, _ := custodyFixture(t, 2)
	b, dir, _ := localCustodyFixture(t, nil)
	source := CustodiedWindow{Custody: b, AnchorDirectory: f.anchor}
	trust := currentWindowTrust(f)
	expected, digest, err := ReadBoundWindow(f.journal, testName, trust)
	if err != nil {
		t.Fatal(err)
	}
	refuseCurrentWindow(t, source, f, trust, ErrCustodyState)
	if head, err := custodyCommit(f, b); err != nil || head != f.next {
		t.Fatal("commit failed", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenLocalCustody(dir, testEnrollment(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close() })
	source.Custody = fresh
	before := f.bytes(t)
	got, pin, err := source.ReadBoundWindow(f.journal, testName, trust)
	if err != nil || pin != digest || !reflect.DeepEqual(got, expected) {
		t.Fatal("reopened head lost its publication", err)
	}
	requireSameRecoveryBytes(t, before, f.bytes(t))
	lease := localLease(t, fresh)
	refuseCurrentWindow(t, source, f, trust, ErrLocked)
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	// A later empty checkpoint advances custody even when no events arrive.
	next, _, p, key := publishForAnchor(t, f.next, 0)
	if head, err := CommitCustodiedPublication(fresh, f.anchor, next, testName, testLimits()); err != nil || head != p.Next {
		t.Fatal(err)
	}
	refuseCurrentWindow(t, source, f, trust, ErrCustodyState)
	if _, still, err := ReadBoundWindow(f.journal, testName, trust); err != nil || still != digest {
		t.Fatal("historical window changed", err)
	}
	latest := currentWindowTrust(recoveryFixture{expected: f.next, next: p.Next, authority: key})
	if _, pin, err := source.ReadBoundWindow(next, testName, latest); err != nil || pin == "" || pin == digest {
		t.Fatal("empty checkpoint lost its own identity", err)
	}
}

func TestCustodiedWindowRefusesUncertainAndChangedHistory(t *testing.T) {
	for _, change := range []string{"typed nil", "pending", "torn ledger", "start", "limits", "authority", "late authority", "late key", "late segment", "late ledger", "close"} {
		t.Run(change, func(t *testing.T) {
			f, b := custodyFixture(t, 2)
			trust := currentWindowTrust(f)
			trust.Source.Authority.PublicKey = bytes.Clone(trust.Source.Authority.PublicKey)
			source := CustodiedWindow{Custody: b, AnchorDirectory: f.anchor}
			if change == "typed nil" {
				source.Custody = (*LocalCustody)(nil)
				refuseCurrentWindow(t, source, f, trust, ErrClosed)
				if err := source.CheckHead(trust); !errors.Is(err, ErrClosed) {
					t.Fatal("missing local custody accepted", err)
				}
				return
			}
			if change == "pending" {
				b.fault = "finish-before"
				if _, err := custodyCommit(f, b); !errors.Is(err, ErrCommitUncertain) {
					t.Fatal(err)
				}
				before := f.bytes(t)
				refuseCurrentWindow(t, source, f, trust, ErrCustodyPending)
				requireSameRecoveryBytes(t, before, f.bytes(t))
				return
			}
			if _, err := custodyCommit(f, b); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "torn ledger":
				path := filepath.Join(f.anchorPath, anchorName)
				data := readFile(t, path)
				if err := os.WriteFile(path, data[:len(data)-1], 0600); err != nil {
					t.Fatal(err)
				}
			case "start":
				trust.Source.Anchor.PreviousSHA256 = f.next.PreviousSHA256
			case "limits":
				trust.MaxFrames = 1
			case "authority":
				trust.Source.Authority.LastSequence++
			case "close":
				b.fault = "close"
			}
			before := f.bytes(t)
			last := b.loads + 2
			b.hook = func(stage string) {
				if stage != "state" || b.loads != last {
					return
				}
				switch change {
				case "late authority":
					b.state.Authority.LastSequence++
				case "late key":
					trust.Source.Authority.PublicKey[0] ^= 1
				case "late segment", "late ledger":
					path := filepath.Join(f.journalPath, testName)
					if change == "late ledger" {
						path = filepath.Join(f.anchorPath, anchorName)
					}
					if err := os.Rename(path, path+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, readFile(t, path+".retained"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			refuseCurrentWindow(t, source, f, trust, nil)
			requireSameRecoveryBytes(t, before, f.bytes(t))
			if b.preparations != 1 || b.finishes != 1 || b.approvals != 0 {
				t.Fatal("read changed custody")
			}
		})
	}
}

func TestCustodiedHeadRechecksIndependentState(t *testing.T) {
	for _, change := range []string{"pending", "policy", "shared key", "read error", "close error", "replacement at close"} {
		t.Run(change, func(t *testing.T) {
			f, b := custodyFixture(t, 2)
			source := CustodiedWindow{Custody: b, AnchorDirectory: f.anchor}
			trust := currentWindowTrust(f)
			if source.WatchHead(trust) != nil {
				t.Fatal("uncommitted publication became current")
			}
			if _, err := custodyCommit(f, b); err != nil {
				t.Fatal(err)
			}
			stable := source.WatchAnchor()
			current := source.WatchHead(trust)
			if stable == nil || current == nil || !current() {
				t.Fatal("missing initial custody")
			}
			before := f.bytes(t)
			switch change {
			case "pending":
				// Stop after Prepare with no write to the anchor ledger.
				next, _, _, _ := publishForAnchor(t, f.next, 0)
				b.fault = "prepare-after"
				if _, err := CommitCustodiedPublication(b, f.anchor, next, testName, testLimits()); !errors.Is(err, ErrCommitUncertain) {
					t.Fatal("failed to interrupt the next commit", err)
				}
				if !errors.Is(source.CheckHead(trust), ErrCustodyPending) {
					t.Fatal("no pending intent")
				}
			case "policy":
				b.state.Authority.LastSequence++
			case "shared key":
				// A borrowed key may be refreshed in both places at once.
				trust.Source.Authority.PublicKey[0] ^= 1
				b.state.Authority.PublicKey = bytes.Clone(trust.Source.Authority.PublicKey)
				if err := source.CheckHead(trust); err != nil {
					t.Fatal("the current keys should still agree", err)
				}
			case "read error":
				b.fault = "state"
			case "close error":
				b.fault = "close"
			case "replacement at close":
				b.hook = func(stage string) {
					if stage != "close" {
						return
					}
					path := filepath.Join(f.anchorPath, anchorName)
					if err := os.Rename(path, path+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, readFile(t, path+".retained"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if !stable() || current() {
				t.Fatal("accepted uncertain custody with an initially unchanged ledger")
			}
			requireSameRecoveryBytes(t, before, f.bytes(t))
		})
	}
}

func TestCustodiedReadsRecheckContinuityAfterLeaseRelease(t *testing.T) {
	f := adjacentPublications(t)
	f.commit(t)
	before := adversarialSnapshot(t, []string{f.anchorPath, f.path})
	initial := f.backend.state.Initial
	state, err := scanAnchors(readFile(t, filepath.Join(f.anchorPath, anchorName)), initial)
	if err != nil {
		t.Fatal(err)
	}
	state.hash[0] ^= 1
	if err := f.source.recheckLedger(initial, state); !errors.Is(err, ErrChanged) {
		t.Fatal("matching head concealed a disputed chain digest", err)
	}
	for _, read := range []string{"head", "single", "retained"} {
		t.Run(read, func(t *testing.T) {
			// A second reader takes the lock during lease closure. No file
			// bytes, names or timestamps need to change for this conflict.
			var lock *os.File
			f.backend.hook = func(stage string) {
				if stage != "close" {
					return
				}
				f.backend.hook = nil
				var err error
				lock, err = openDirectory(f.source.AnchorDirectory)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := lock.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			switch read {
			case "head":
				if err := f.source.CheckHead(f.last.Trust); !errors.Is(err, ErrLocked) {
					t.Fatal("head survived ledger contention", err)
				}
			case "single":
				window, digest, err := f.source.ReadBoundWindow(f.dir, f.last.Name, f.last.Trust)
				if !errors.Is(err, ErrLocked) || digest != "" || !reflect.DeepEqual(window, PublishedWindow{}) {
					t.Fatal("disputed publication released a window or receipt", err)
				}
			case "retained":
				f.refuse(t, ErrLocked)
			}
		})
		f.verify(t)
	}
	requireAdversarialSnapshot(t, before, []string{f.anchorPath, f.path})
}

func TestCustodiedReadKeepsFileIdentityAcrossLease(t *testing.T) {
	for _, boundary := range []string{"acquire", "close"} {
		for _, change := range []string{"head", "ledger", "segment", "checkpoint"} {
			t.Run(boundary+"/"+change, func(t *testing.T) {
				f, b := custodyFixture(t, 2)
				if _, err := custodyCommit(f, b); err != nil {
					t.Fatal(err)
				}
				source := CustodiedWindow{Custody: b, AnchorDirectory: f.anchor}
				trust := currentWindowTrust(f)
				before := f.bytes(t)
				path := filepath.Join(f.anchorPath, anchorName)
				switch change {
				case "segment":
					path = filepath.Join(f.journalPath, testName)
				case "checkpoint":
					_, checkpoint := checkpointNames(testName)
					path = filepath.Join(f.journalPath, checkpoint)
				}
				original := readFile(t, path)
				b.hook = func(stage string) {
					if stage != boundary {
						return
					}
					b.hook = nil
					if err := os.Rename(path, path+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, original, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if change == "head" {
					if !errors.Is(source.CheckHead(trust), ErrUnsafeStorage) {
						t.Fatal("released a head after ledger replacement")
					}
				} else {
					refuseCurrentWindow(t, source, f, trust, ErrUnsafeStorage)
				}
				if b.hook != nil || !bytes.Equal(readFile(t, path+".retained"), original) {
					t.Fatal("missed the replacement or changed the original")
				}
				requireSameRecoveryBytes(t, before, f.bytes(t))
				if _, pin, err := source.ReadBoundWindow(f.journal, testName, trust); err != nil || pin == "" {
					t.Fatal("fresh review failed or retained a lock", err)
				}
			})
		}
	}
}
