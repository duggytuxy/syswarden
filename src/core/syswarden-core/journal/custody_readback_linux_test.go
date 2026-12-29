package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Keep the same mandatory child probes and protected inventory checks.
// Each refusal must now also allow a verified resume on the held ledger.
func probeDuringResume(t *testing.T, f recoveryFixture, canary, attack, path string) {
	t.Helper()
	b := &testCustody{state: RestartState{Initial: f.expected, Head: f.expected, Authority: f.authority}}
	probes := 0
	b.hook = func(stage string) {
		if stage != "state" || b.loads != 2 {
			return
		}
		other, err := OpenAnchorStore(f.anchor, f.expected, f.expected)
		if other != nil || !errors.Is(err, ErrLocked) {
			t.Fatal("resume released the ledger lock before the probe", err)
		}
		runAdversary(t, canary, attack, path, nil)
		probes++
	}
	head, err := ResumeCustodiedAnchor(b, f.anchor)
	if err != nil || probes != 1 || head != f.expected {
		t.Fatal("anchor probe or verified resume failed", err)
	}
}

// Trigger the change on the last protected state lookup before the local
// result or the independent Finish. Preserve each original fixture inode.
func TestCustodyReadbackPreservesDisputedRecovery(t *testing.T) {
	for _, operation := range []string{"commit", "plan", "apply"} {
		for _, change := range []string{"ledger", "segment", "checkpoint", "pending"} {
			t.Run(operation+"/"+change, func(t *testing.T) {
				var f recoveryFixture
				var b *testCustody
				var plan AnchorRecoveryPlan
				lookup := 2
				switch operation {
				case "commit":
					f, b = custodyFixture(t, 1)
					lookup = 4
				case "plan", "apply":
					f, b, plan = completePendingCustody(t)
					if operation == "apply" {
						b.approved = plan.SHA256
						lookup = 3
					}
				}
				want := b.loads + lookup
				finishes := b.finishes
				dirs := []string{f.anchorPath, f.journalPath}
				var before map[string]adversarialFileState
				b.hook = func(stage string) {
					if stage != "state" || b.loads != want {
						return
					}
					pending, final := checkpointNames(testName)
					dir, name := f.journalPath, final
					switch change {
					case "ledger":
						dir, name = f.anchorPath, anchorName
					case "segment":
						name = testName
					}
					root, err := os.OpenRoot(dir)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = root.Close() }()
					raw, err := root.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					if change == "pending" {
						name = pending
					} else if err := root.Rename(name, "retained"); err != nil {
						t.Fatal(err)
					}
					if err := root.WriteFile(name, raw, 0600); err != nil {
						t.Fatal(err)
					}
					before = adversarialSnapshot(t, dirs)
				}
				switch operation {
				case "plan":
					got, err := PlanCustodiedRecovery(b, f.anchor, f.journal)
					if err == nil || got.Document != nil || got.SHA256 != "" {
						t.Fatal("returned a stale plan")
					}
				case "commit", "apply":
					run := func() error {
						if operation == "commit" {
							head, err := custodyCommit(f, b)
							requireNoCustodyResult(t, head, err)
							return err
						}
						head, err := ApplyCustodiedRecovery(b, f.anchor, f.journal, plan.SHA256)
						requireNoCustodyResult(t, head, err)
						return err
					}
					if !errors.Is(run(), ErrCommitUncertain) {
						t.Fatal("lost the uncertain outcome")
					}
				}
				if before == nil || b.state.Head != f.expected || b.state.Pending.After != f.next || b.finishes != finishes {
					t.Fatal("lost the pending transition or finished custody")
				}
				requireAdversarialSnapshot(t, before, dirs)
				head, err := ResumeCustodiedAnchor(b, f.anchor)
				requireNoCustodyResult(t, head, err)
				if !errors.Is(err, ErrCustodyPending) {
					t.Fatal("pending custody no longer blocks resume", err)
				}
			})
		}
	}
}

func TestCustodyReadbackRequiresPrivateAnchor(t *testing.T) {
	for _, change := range []string{"file mode", "directory mode", "link", "replacement", "altered"} {
		t.Run(change, func(t *testing.T) {
			f, b := custodyFixture(t, 1)
			if head, err := custodyCommit(f, b); err != nil || head != f.next {
				t.Fatal("initial custody commit failed", err)
			}
			root, err := os.OpenRoot(f.anchorPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			initial := readFile(t, filepath.Join(f.anchorPath, anchorName))
			want := b.loads + 2
			dirs := []string{f.anchorPath, f.journalPath}
			var before map[string]adversarialFileState
			b.hook = func(stage string) {
				if stage != "state" || b.loads != want {
					return
				}
				var err error
				switch change {
				case "file mode":
					err = root.Chmod(anchorName, 0640) // #nosec G302 -- [0640] This mode adds group read to the private anchor during readback so resumption must return no custody result.
				case "directory mode":
					err = root.Chmod(".", 0750) // #nosec G302 -- [0750] This mode grants group access to the private anchor directory during readback to test rejection of changed access.
				case "link":
					err = root.Link(anchorName, "alias")
				case "replacement", "altered":
					data := bytes.Clone(initial)
					if change == "altered" {
						data[len(data)-1] ^= 1
					}
					if err = root.Rename(anchorName, "retained"); err == nil {
						err = root.WriteFile(anchorName, data, 0600)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				before = adversarialSnapshot(t, dirs)
			}
			head, err := ResumeCustodiedAnchor(b, f.anchor)
			requireNoCustodyResult(t, head, err)
			if before == nil || b.state.Head != f.next || !errors.Is(err, ErrChanged) {
				t.Fatal("changed access was not detected", err)
			}
			requireAdversarialSnapshot(t, before, dirs)
		})
	}
}
