//go:build linux

package cronstate

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDisabledHAPreflightAdmitsOnlyExactOwnedRetirement(t *testing.T) {
	reader := &testLegacyReader{content: "# administrator root schedule\n", present: true}
	options, directory := testCronOptions(t, reader)
	options.RandomMinute = func() (int, error) { return 29, nil }
	if _, err := ReconcileFeed(options); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileHA(options, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "administrator"), []byte("17 * * * * root /usr/local/sbin/administrator-job\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before := snapshotCronLockFiles(t, root)
	inspection, err := PreflightSelected(options, true, false)
	if err != nil || !inspection.OwnedHA {
		t.Fatal("owned retirement was not reviewable", err)
	}
	observed, digest, err := PreflightForActivation(options, false)
	if err != nil || !observed.OwnedHA || digest == "" {
		t.Fatal("owned retirement was not included in activation evidence", err)
	}
	if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
		t.Fatal("readiness changed scheduling before approval")
	}
	if err := ReconcileHA(options, false); err != nil {
		t.Fatal(err)
	}
	after, err := Inspect(options)
	if err != nil || after.OwnedHA || !after.OwnedFeed || after.FeedMinute != 29 {
		t.Fatal("HA retirement changed feed selection", after, err)
	}
	final := snapshotCronLockFiles(t, root)
	if final["administrator"] != before["administrator"] || reader.content != "# administrator root schedule\n" {
		t.Fatal("administrator scheduling changed")
	}
	if len(final) != 2 {
		t.Fatal("HA retirement left transaction artifacts", final)
	}
	if err := ReconcileHA(options, false); err != nil {
		t.Fatal("idempotent HA retirement", err)
	}
	if !reflect.DeepEqual(final, snapshotCronLockFiles(t, root)) {
		t.Fatal("idempotent HA retirement changed evidence")
	}
}

func TestDisabledHAStillRefusesLegacyAndModifiedOwnedSchedules(t *testing.T) {
	for _, kind := range []string{"legacy", "modified-owned"} {
		t.Run(kind, func(t *testing.T) {
			reader := &testLegacyReader{}
			options, directory := testCronOptions(t, reader)
			if kind == "legacy" {
				reader.set(legacyHA(), true)
			} else {
				if err := ReconcileHA(options, true); err != nil {
					t.Fatal(err)
				}
				root, err := os.OpenRoot(directory)
				if err != nil {
					t.Fatal(err)
				}
				content, err := root.ReadFile(DefaultFileName)
				if err != nil {
					t.Fatal(err)
				}
				file, err := root.OpenFile(DefaultFileName, os.O_WRONLY|os.O_TRUNC, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = file.Write(append(content, []byte("# administrator edit\n")...)); err != nil {
					t.Fatal(err)
				}
				if err = file.Close(); err != nil {
					t.Fatal(err)
				}
				if err = root.Close(); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			before := snapshotCronLockFiles(t, root)
			if _, err := PreflightSelected(options, true, false); err == nil {
				t.Fatal("ambiguous retirement admitted")
			}
			if _, _, err := PreflightForActivation(options, false); err == nil {
				t.Fatal("ambiguous retirement offered activation")
			}
			if err := ReconcileHA(options, false); err == nil {
				t.Fatal("ambiguous retirement applied")
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("refusal changed administrator state")
			}
		})
	}
}
