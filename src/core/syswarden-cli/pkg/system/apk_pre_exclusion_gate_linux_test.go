//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAPKPreExclusionGateRetiresOnlyPublishedInodeOrRecordsAbsence(t *testing.T) {
	for _, published := range []bool{false, true} {
		name := "absent-before-publication"
		if published {
			name = "exact-published-inode"
		}
		t.Run(name, func(t *testing.T) {
			parent, journal, stage, digest := apkPublicationFixture(t)
			intentSHA := retainAPKPublicationFixture(t, journal, stage, digest)
			if published {
				if _, err := stage.Publish(t.Context(), journal, intentSHA); err != nil {
					t.Fatal(err)
				}
			}
			checks := 0
			check := func() error { checks++; return nil }
			if err := inspectAPKPreExclusionGate(parent, journal, stage.publication, intentSHA, 0700); err != nil {
				t.Fatal(err)
			}
			if err := retireAPKPreExclusionGate(t.Context(), parent, journal, stage.publication, intentSHA, 0700, check); err != nil {
				t.Fatal(err)
			}
			if checks < 3 {
				t.Fatal("gate retirement omitted independent revalidation")
			}
			if _, err := parent.root.Lstat("active-hook"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("gate remains", err)
			}
			if err := inspectAPKPreExclusionGate(parent, journal, stage.publication, intentSHA, 0700); err != nil {
				t.Fatal(err)
			}
			if err := retireAPKPreExclusionGate(t.Context(), parent, journal, stage.publication, intentSHA, 0700, check); err != nil {
				t.Fatal("exact interrupted retirement could not close", err)
			}
			retireName, absentName, _ := apkPreExclusionGateRecordNames(stage.publication.Name)
			expected, unexpected := absentName, retireName
			if published {
				expected, unexpected = retireName, absentName
			}
			if _, err := journal.root.Lstat(expected); err != nil {
				t.Fatal("positive retirement witness absent", err)
			}
			if _, err := journal.root.Lstat(unexpected); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("conflicting witness exists", err)
			}
		})
	}
}

func TestAPKPreExclusionGatePreservesSubstitutionAndLateRefusal(t *testing.T) {
	for _, change := range []string{"same-bytes-replacement", "guard-refusal", "reappeared-after-absence"} {
		t.Run(change, func(t *testing.T) {
			parent, journal, stage, digest := apkPublicationFixture(t)
			intentSHA := retainAPKPublicationFixture(t, journal, stage, digest)
			target := filepath.Join(parent.file.Name(), "active-hook")
			check := func() error { return nil }
			if change == "reappeared-after-absence" {
				if err := retireAPKPreExclusionGate(t.Context(), parent, journal, stage.publication, intentSHA, 0700, check); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, stage.publication.Anonymous.Content, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			} else {
				if _, err := stage.Publish(t.Context(), journal, intentSHA); err != nil {
					t.Fatal(err)
				}
				if change == "same-bytes-replacement" {
					if err := os.Rename(target, target+".saved"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(target, stage.publication.Anonymous.Content, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
				} else {
					check = func() error { return errors.New("independent administrator witness changed") }
				}
			}
			before, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if err := retireAPKPreExclusionGate(t.Context(), parent, journal, stage.publication, intentSHA, 0700, check); err == nil {
				t.Fatal("ambiguous gate retirement succeeded")
			}
			after, err := os.Stat(target)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("refusal changed the named gate", err)
			}
			data, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil || string(data) != string(stage.publication.Anonymous.Content) {
				t.Fatal("refusal changed gate bytes", err)
			}
		})
	}
}

func TestAPKPreExclusionGateGuardsJournalImmediatelyBeforeRenameAndUnlink(t *testing.T) {
	for _, boundary := range []int{2, 4} {
		t.Run(map[int]string{2: "before-rename", 4: "before-unlink"}[boundary], func(t *testing.T) {
			parent, directory, stage, digest := apkPublicationFixture(t)
			publicationSHA := retainAPKPublicationFixture(t, directory, stage, digest)
			if _, err := stage.Publish(t.Context(), directory, publicationSHA); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"candidate-helper", "execution-plan.json", "execution-approval.json", "native-gate-intent.json", "original-runtime.json"} {
				mode := os.FileMode(0600)
				if name == "candidate-helper" {
					mode = 0700
				}
				if err := os.WriteFile(filepath.Join(directory.file.Name(), name), []byte("{}\n"), mode); err != nil {
					t.Fatal(err)
				}
			}
			journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			calls := 0
			guard := func(name string, raw []byte) error {
				calls++
				if calls == boundary {
					if err := os.WriteFile(filepath.Join(directory.file.Name(), "native-started.json"), []byte("retained attempted evidence\n"), 0600); err != nil {
						return err
					}
				}
				return journal.Admit(t.Context(), name, raw)
			}
			err = retireAPKPreExclusionGateGuarded(t.Context(), parent, directory, stage.publication, publicationSHA, 0700, func() error { return nil }, guard)
			if err == nil || calls != boundary {
				t.Fatalf("mutation did not stop at guarded boundary: %d %v", calls, err)
			}
			raw, err := readAPKTransitionBytes(directory, "pre-exclusion-retire-dispatcher.json", 16384)
			if err != nil {
				t.Fatal(err)
			}
			var intent apkTerminalGateRetirement
			if err := decodeAPKTransitionJSON(raw, &intent); err != nil {
				t.Fatal(err)
			}
			name := "active-hook"
			if boundary == 4 {
				name = intent.Quarantine
			}
			retained, err := parent.root.Lstat(name)
			if err != nil {
				t.Fatal("exact gate was deleted after journal authority changed", err)
			}
			identity, err := apkLauncherIdentity(retained)
			if err != nil || identity.Inode != stage.publication.Anonymous.Identity.Inode {
				t.Fatal("retained gate lost original inode", err)
			}
		})
	}
}
