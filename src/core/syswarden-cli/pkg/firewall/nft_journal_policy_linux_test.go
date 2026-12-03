//go:build linux

package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func fixtureNFTJournalPolicy(t *testing.T, previous bool, phase nftTransactionPhase, published bool) (string, *nftTransactionJournal, os.FileInfo) {
	t.Helper()
	directory := t.TempDir()
	active := filepath.Join(directory, filepath.Base(nftStateFile))
	var old os.FileInfo
	var err error
	if previous {
		if err := writePrivateFile(active, []byte("original\n")); err != nil {
			t.Fatal(err)
		}
		old, err = os.Stat(active)
		if err != nil {
			t.Fatal(err)
		}
	}
	staged := filepath.Join(directory, "writer-candidate")
	candidate := []byte("candidate\n")
	if err := writePrivateFile(staged, candidate); err != nil {
		t.Fatal(err)
	}
	journal, err := prepareNFTTransactionJournal(directory, recoveryFixtureTransactionID, "", false, nftDynamicSetPresence{}, candidate, staged, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []nftTransactionPhase{nftTransactionApplied, nftTransactionVerified, nftTransactionPersisted} {
		if journal.Phase == phase {
			break
		}
		if err := updateNFTTransactionJournal(directory, journal, next); err != nil {
			t.Fatal(err)
		}
		if next == nftTransactionVerified && published {
			if err := publishNFTJournalPolicy(directory, staged, journal); err != nil {
				t.Fatal(err)
			}
		}
	}
	return directory, journal, old
}

func TestNFTJournalPolicyRestoresOriginalInode(t *testing.T) {
	for _, previous := range []bool{false, true} {
		for _, published := range []bool{false, true} {
			t.Run(fmt.Sprintf("previous-%t-published-%t", previous, published), func(t *testing.T) {
				directory, journal, old := fixtureNFTJournalPolicy(t, previous, nftTransactionVerified, published)
				runner := newFakeNFTRunner(minimalVerificationPlan(0))
				if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err != nil {
					t.Fatal(err)
				}
				active, stage := nftJournalPolicyPaths(directory, journal)
				got, err := os.Stat(active)
				if previous && (err != nil || !os.SameFile(old, got)) || !previous && !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("previous policy inode differs: %v", err)
				}
				for _, path := range []string{stage, nftTransactionJournalPath(directory)} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected remainder %s: %v", path, err)
					}
				}
				if runner.rollbackApplyCalls != 1 {
					t.Fatal("kernel recovery did not run exactly once")
				}
			})
		}
	}
}

func TestNFTJournalPolicyPreservesAdministratorReplacement(t *testing.T) {
	for _, cold := range []bool{false, true} {
		for _, previous := range []bool{false, true} {
			for _, phase := range []nftTransactionPhase{nftTransactionPrepared, nftTransactionApplied, nftTransactionVerified, nftTransactionPersisted} {
				for _, published := range []bool{false, true} {
					if published && (phase == nftTransactionPrepared || phase == nftTransactionApplied) || phase == nftTransactionPersisted && (!published || !cold) {
						continue
					}
					t.Run(fmt.Sprintf("cold-%t-previous-%t-%s-published-%t", cold, previous, phase, published), func(t *testing.T) {
						directory, journal, _ := fixtureNFTJournalPolicy(t, previous, phase, published)
						active, _ := nftJournalPolicyPaths(directory, journal)
						replacement := filepath.Join(directory, "operator-policy")
						data := "candidate\n"
						if previous && !published {
							data = "original\n"
						}
						if err := writePrivateFile(replacement, []byte(data)); err != nil {
							t.Fatal(err)
						}
						identity, err := os.Stat(replacement)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(replacement, active); err != nil {
							t.Fatal(err)
						}
						runner := newFakeNFTRunner(minimalVerificationPlan(0))
						if cold {
							err = recoverPendingNftablesTransaction(t.Context(), runner, directory)
						} else {
							err = rollbackJournaledNftables(runner, directory, journal, newNFTDynamicSnapshot(time.Now()))
						}
						if err == nil || runner.rollbackApplyCalls != 0 {
							t.Fatal("ambiguous policy authorized kernel rollback")
						}
						got, err := os.Stat(active)
						if err != nil || !os.SameFile(identity, got) {
							t.Fatal("administrator file changed", err)
						}
						if _, err := readNFTTransactionJournal(directory); err != nil {
							t.Fatal("recovery journal lost", err)
						}
					})
				}
			}
		}
	}
}

func TestNFTJournalPolicyRetainsLegacyCandidate(t *testing.T) {
	directory := t.TempDir()
	source := []byte("candidate\n")
	journal, err := newNFTTransactionJournal(directory, recoveryFixtureTransactionID, "", false, nftDynamicSetPresence{}, source)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []nftTransactionPhase{nftTransactionApplied, nftTransactionVerified} {
		if err := updateNFTTransactionJournal(directory, journal, phase); err != nil {
			t.Fatal(err)
		}
	}
	active, _ := nftJournalPolicyPaths(directory, journal)
	if err := writePrivateFile(active, source); err != nil {
		t.Fatal(err)
	}
	runner := newFakeNFTRunner(minimalVerificationPlan(0))
	if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err == nil || runner.rollbackApplyCalls != 0 {
		t.Fatal("unattributed legacy candidate authorized rollback")
	}
	if _, err := readNFTTransactionJournal(directory); err != nil {
		t.Fatal(err)
	}
	if err := verifyNFTPersistentPolicy(active, true, nftSHA256Hex(source)); err != nil {
		t.Fatal(err)
	}
}

type nftJournalChangingRunner struct {
	*fakeNFTRunner
	change func()
}

func (r *nftJournalChangingRunner) Run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	if r.change != nil {
		change := r.change
		r.change = nil
		change()
	}
	return r.fakeNFTRunner.Run(ctx, input, args...)
}

func TestNFTJournalPolicyRechecksAtKernelDispatch(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
	active, _ := nftJournalPolicyPaths(directory, journal)
	runner := &nftJournalChangingRunner{fakeNFTRunner: newFakeNFTRunner(minimalVerificationPlan(0)), change: func() {
		if err := os.WriteFile(active, []byte("administrator edit\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err == nil || runner.rollbackApplyCalls != 0 {
		t.Fatal("changed active policy was accepted during kernel preparation")
	}
	if data, err := readRootedNFTFile(active); err != nil || string(data) != "administrator edit\n" {
		t.Fatal("administrator policy was changed", err)
	}
	if _, err := readNFTTransactionJournal(directory); err != nil {
		t.Fatal(err)
	}
}

func TestNFTJournalPolicyPreservesChangesAroundExchange(t *testing.T) {
	for _, publish := range []bool{false, true} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("publish-%t-edit-after-%t", publish, after), func(t *testing.T) {
				directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, !publish)
				active, stage := nftJournalPolicyPaths(directory, journal)
				from, to := active, stage
				if publish {
					from, to = stage, active
					if err := moveNFTPolicy(filepath.Join(directory, "writer-candidate"), stage, false); err != nil {
						t.Fatal(err)
					}
				}
				replacement := filepath.Join(directory, "operator-replacement")
				if err := writePrivateFile(replacement, []byte("owner changed the policy\n")); err != nil {
					t.Fatal(err)
				}
				expected, err := os.Stat(replacement)
				if err != nil {
					t.Fatal(err)
				}
				move := func(from, to string, exchange bool) error {
					if !after {
						if err := os.Rename(replacement, active); err != nil {
							return err
						}
					}
					if err := moveNFTPolicy(from, to, exchange); err != nil {
						return err
					}
					if after {
						return os.Rename(replacement, active)
					}
					return nil
				}
				if err := moveNFTJournalPolicy(from, to, journal.CandidateObject, journal.PreviousObject, active, move); err == nil {
					t.Fatal("concurrent replacement accepted")
				}
				got, err := os.Stat(active)
				if err != nil || !os.SameFile(got, expected) {
					t.Fatal("concurrent operator change displaced from active path", err)
				}
				if _, err := readNFTTransactionJournal(directory); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestNFTJournalPolicyPreservesConcurrentStageReplacement(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
	_, stage := nftJournalPolicyPaths(directory, journal)
	foreign := filepath.Join(directory, "foreign")
	if err := writePrivateFile(foreign, []byte("administrator private receipt\n")); err != nil {
		t.Fatal(err)
	}
	expected, err := os.Stat(foreign)
	if err != nil {
		t.Fatal(err)
	}
	err = retireNFTPolicyStage(stage, journal.PreviousObject, func() error { return nil }, func(fromFD int, from string, toFD int, to string, flags uint) error {
		if err := os.Rename(foreign, stage); err != nil {
			return err
		}
		return unix.Renameat2(fromFD, from, toFD, to, flags)
	})
	if err == nil {
		t.Fatal("concurrent private stage replacement accepted")
	}
	got, err := os.Stat(stage)
	if err != nil || !os.SameFile(expected, got) {
		t.Fatal("private administrator replacement lost", err)
	}
}

func TestNFTJournalPolicyRefusesRegressedPhase(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, false)
	disk := *journal
	disk.Phase = nftTransactionPrepared
	if err := writeNFTTransactionJournal(directory, &disk, false); err != nil {
		t.Fatal(err)
	}
	runner := newFakeNFTRunner(minimalVerificationPlan(0))
	if err := rollbackJournaledNftables(runner, directory, journal, newNFTDynamicSnapshot(time.Now())); err == nil || runner.rollbackApplyCalls != 0 {
		t.Fatal("regressed durable phase authorized a mutation")
	}
}

func TestNFTJournalPolicyPreservesChangedReceiptBeforeRollback(t *testing.T) {
	directory, journal := fixtureNFTPolicyOwnershipJournal(t, true)
	journal.Phase = nftTransactionVerified
	if err := writeNFTTransactionJournal(directory, journal, false); err != nil {
		t.Fatal(err)
	}
	receipt := filepath.Join(directory, nftPolicyOwnershipName)
	if err := os.WriteFile(receipt, []byte("administrator receipt"), 0600); err != nil {
		t.Fatal(err)
	}
	active, _ := nftJournalPolicyPaths(directory, journal)
	before, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	runner := newFakeNFTRunner(minimalVerificationPlan(0))
	if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err == nil || runner.rollbackApplyCalls != 0 {
		t.Fatal("changed receipt accepted")
	}
	after, err := os.Stat(active)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("active policy changed", err)
	}
	if data, err := readRootedNFTFile(receipt); err != nil || string(data) != "administrator receipt" {
		t.Fatal("administrator receipt modified", err)
	}
	if _, err := readNFTTransactionJournal(directory); err != nil {
		t.Fatal(err)
	}
}

func TestNFTJournalPolicyLegacyReceiptCannotAdoptCandidate(t *testing.T) {
	directory, journal := fixtureNFTPolicyOwnershipJournal(t, true)
	journal.SchemaVersion = 2
	journal.CandidateObject, journal.PreviousObject = "", ""
	if err := writeNFTTransactionJournal(directory, journal, false); err != nil {
		t.Fatal(err)
	}
	runner := newFakeNFTRunner(minimalVerificationPlan(0))
	if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err == nil || runner.rollbackApplyCalls != 0 {
		t.Fatal("legacy journal authorized publishing a new receipt")
	}
	receipt, err := readOptionalNFTPolicyOwnership(filepath.Join(directory, nftPolicyOwnershipName))
	if err != nil || string(receipt) != string(journal.PreviousOwnership) {
		t.Fatal("changed historical receipt", err)
	}
	if _, err := readNFTTransactionJournal(directory); err != nil {
		t.Fatal(err)
	}
}

func TestNFTJournalPolicyRecoveringDisplacedFileDoesNotReplaceNewActiveFile(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
	active, stage := nftJournalPolicyPaths(directory, journal)
	foreign := filepath.Join(directory, "new-policy")
	if err := writePrivateFile(foreign, []byte("new administrator policy")); err != nil {
		t.Fatal(err)
	}
	expected, err := os.Stat(foreign)
	if err != nil {
		t.Fatal(err)
	}
	move := func(fromFD int, from string, toFD int, to string, flags uint) error {
		if from == filepath.Base(stage) && to == filepath.Base(active) {
			if err := os.Rename(foreign, active); err != nil {
				return err
			}
		}
		return unix.Renameat2(fromFD, from, toFD, to, flags)
	}
	if err := returnNFTDisplacedPolicy(active, stage, journal.CandidateObject, move); err == nil {
		t.Fatal("late replacement accepted during repair")
	}
	got, err := os.Stat(active)
	if err != nil || !os.SameFile(got, expected) {
		t.Fatal("late administrator change displaced", err)
	}
	for path, want := range map[string]string{stage: journal.PreviousObject, filepath.Join(stage+".exchange", "captured"): journal.CandidateObject} {
		got, err := nftPolicyFileObject(path, "")
		if err != nil || got != want {
			t.Fatal("private transaction image lost", path, err)
		}
	}
	runner := newFakeNFTRunner(minimalVerificationPlan(0))
	if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err == nil || runner.rollbackApplyCalls != 0 {
		t.Fatal("outstanding custody authorized cold mutation")
	}
}

func TestNFTJournalPolicyRefusesUnknownPrivateCustody(t *testing.T) {
	for _, suffix := range []string{".exchange", ".retiring"} {
		t.Run(suffix, func(t *testing.T) {
			directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionPrepared, false)
			_, stage := nftJournalPolicyPaths(directory, journal)
			custody := stage + suffix
			if err := os.Mkdir(custody, 0700); err != nil {
				t.Fatal(err)
			}
			foreign := filepath.Join(custody, "administrator-file")
			if err := writePrivateFile(foreign, []byte("retain")); err != nil {
				t.Fatal(err)
			}
			runner := newFakeNFTRunner(minimalVerificationPlan(0))
			if err := recoverPendingNftablesTransaction(t.Context(), runner, directory); err == nil || runner.rollbackApplyCalls != 0 {
				t.Fatal("unknown custody authorized cold mutation")
			}
			if data, err := readRootedNFTFile(foreign); err != nil || string(data) != "retain" {
				t.Fatal("private administrator file changed", err)
			}
			if _, err := readNFTTransactionJournal(directory); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNFTJournalPolicyVerifiesExchangedObjectBeforeCommit(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
	active, _ := nftJournalPolicyPaths(directory, journal)
	path := filepath.Join(directory, "admin-policy")
	if err := writePrivateFile(path, []byte("candidate\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, active); err != nil {
		t.Fatal(err)
	}
	if err := checkNFTJournalDiskObjects(directory, journal, true); err == nil {
		t.Fatal("same bytes authorized committing a replaced persistent policy")
	}
	found, err := readNFTTransactionJournal(directory)
	if err != nil || found.Phase != nftTransactionVerified {
		t.Fatal("uncommitted decision was lost", err)
	}
}

func TestNFTJournalPolicyRequiresPreviousInodeInStageBeforeCommit(t *testing.T) {
	for _, custody := range []bool{false, true} {
		t.Run(fmt.Sprintf("premature-custody-%t", custody), func(t *testing.T) {
			directory, journal, old := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
			_, stage := nftJournalPolicyPaths(directory, journal)
			destination := filepath.Join(directory, "retained-control")
			if custody {
				if err := os.Mkdir(stage+".retiring", 0700); err != nil {
					t.Fatal(err)
				}
				destination = filepath.Join(stage+".retiring", "captured")
			}
			if err := moveNFTPolicy(stage, destination, false); err != nil {
				t.Fatal(err)
			}
			if err := checkNFTJournalDiskObjects(directory, journal, true); err == nil {
				t.Fatal("lost staging custody authorized persistence")
			}
			info, err := os.Stat(destination)
			if err != nil || !os.SameFile(info, old) {
				t.Fatal("previous inode lost", err)
			}
			got, err := readNFTTransactionJournal(directory)
			if err != nil || got.Phase != nftTransactionVerified {
				t.Fatal("verified evidence lost", err)
			}
		})
	}
}

func TestNFTJournalPolicyCustodyRefusesLinkedAncestor(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
	active, stage := nftJournalPolicyPaths(directory, journal)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Dir(directory), alias); err != nil {
		t.Fatal(err)
	}
	linkedDirectory := filepath.Join(alias, filepath.Base(directory))
	linkedStage := filepath.Join(linkedDirectory, filepath.Base(stage))
	if err := returnNFTDisplacedPolicy(filepath.Join(linkedDirectory, filepath.Base(active)), linkedStage, journal.CandidateObject, unix.Renameat2); err == nil {
		t.Fatal("exchange accepted a linked ancestor")
	}
	if err := retireNFTPolicyStage(linkedStage, journal.PreviousObject, func() error { return nil }, unix.Renameat2); err == nil {
		t.Fatal("retirement accepted a linked ancestor")
	}
	for _, suffix := range []string{".exchange", ".retiring"} {
		if _, err := os.Lstat(stage + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("custody %s appeared before refusing a linked ancestor: %v", suffix, err)
		}
	}
	for name, expected := range map[string]string{active: journal.CandidateObject, stage: journal.PreviousObject} {
		if got, err := nftPolicyFileObject(name, ""); err != nil || got != expected {
			t.Fatal("original policy changed", name, err)
		}
	}
}

func TestNFTJournalPolicyCustodyRefusesNonPrivateDirectory(t *testing.T) {
	parent := t.TempDir()
	stage := filepath.Join(parent, ".firewall.pending")
	for _, mode := range []os.FileMode{0700, 0750} {
		custody := stage + ".retiring"
		if mode == 0700 {
			if err := os.Mkdir(custody, mode); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Chmod(custody, mode); err != nil {
			t.Fatal(err)
		}
		directory, err := openNFTPolicyParent(stage)
		if err != nil {
			t.Fatal(err)
		}
		fd, err := openNFTPolicyCustody(directory, filepath.Base(custody), false)
		if closeErr := directory.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if fd != nil {
			if closeErr := fd.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if (err == nil) != (mode == 0700) {
			t.Fatalf("unexpected custody check for mode %o: %v", mode, err)
		}
	}
}

func TestNFTJournalPolicyCustodyRemainsBoundAcrossParentReplacement(t *testing.T) {
	for _, exchange := range []bool{false, true} {
		t.Run(fmt.Sprintf("exchange-%t", exchange), func(t *testing.T) {
			directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
			active, stage := nftJournalPolicyPaths(directory, journal)
			original := filepath.Join(t.TempDir(), "original")
			foreign := t.TempDir()
			suffix, expected := ".retiring", journal.PreviousObject
			if exchange {
				suffix, expected = ".exchange", journal.CandidateObject
			}
			foreignCustody := filepath.Join(foreign, filepath.Base(stage)+suffix)
			if err := os.Mkdir(foreignCustody, 0700); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(foreignCustody, "captured")
			if err := writePrivateFile(sentinel, []byte("administrator")); err != nil {
				t.Fatal(err)
			}
			move := func(fromFD int, from string, toFD int, to string, flags uint) error {
				if err := os.Rename(directory, original); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(foreign, directory); err != nil {
					t.Fatal(err)
				}
				return unix.Renameat2(fromFD, from, toFD, to, flags)
			}
			var err error
			if exchange {
				err = returnNFTDisplacedPolicy(active, stage, expected, move)
			} else {
				err = retireNFTPolicyStage(stage, expected, func() error { return nil }, move)
			}
			if err == nil {
				t.Fatal("replaced parent accepted")
			}
			captured := filepath.Join(original, filepath.Base(stage)+suffix, "captured")
			if got, err := nftPolicyFileObject(captured, ""); err != nil || got != expected {
				t.Fatal("capture did not stay inside the original directory", err)
			}
			if data, err := readRootedNFTFile(sentinel); err != nil || string(data) != "administrator" {
				t.Fatal("administrator file changed", err)
			}
		})
	}
}

func TestNFTJournalPolicyCustodyFinishesOriginalFiles(t *testing.T) {
	directory, journal, _ := fixtureNFTJournalPolicy(t, true, nftTransactionVerified, true)
	active, stage := nftJournalPolicyPaths(directory, journal)
	if err := returnNFTDisplacedPolicy(active, stage, journal.CandidateObject, unix.Renameat2); err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]string{active: journal.PreviousObject, stage: journal.CandidateObject} {
		if got, err := nftPolicyFileObject(name, ""); err != nil || got != expected {
			t.Fatal("original exchanged policy differs", name, err)
		}
	}
	// The guarded callback can interrupt retirement after the capture is durable.
	stop := errors.New("stop before unlink")
	if err := retireNFTPolicyStage(stage, journal.CandidateObject, func() error { return stop }, unix.Renameat2); !errors.Is(err, stop) {
		t.Fatal("retirement did not preserve the staged file", err)
	}
	if got, err := nftPolicyFileObjectInCustody(stage + ".retiring"); err != nil || got != journal.CandidateObject {
		t.Fatal("durable capture differs", err)
	}
	if err := retireNFTPolicyStage(stage, journal.CandidateObject, func() error { return nil }, unix.Renameat2); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{stage, stage + ".exchange", stage + ".retiring"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected remaining custody %s: %v", path, err)
		}
	}
	if got, err := nftPolicyFileObject(active, ""); err != nil || got != journal.PreviousObject {
		t.Fatal("retirement changed the original policy", err)
	}
}
