//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// This fixture models the service filesystem projection of inactive package
// staging. It does not claim normal package installation, consumer exclusion,
// native manager acceptance, or permission to release a package hook.
func apkAbsentServicesFixture(t *testing.T, name string, setup ...func(string)) (string, apkRemovalKeeperJournalRecord, *os.File, *apkRemovalHostEvidence, authenticatedAPKCandidate) {
	t.Helper()
	prepare := func(host string) {
		for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
			for _, directory := range []string{"etc/init.d", "etc/runlevels/default"} {
				if err := os.Remove(filepath.Join(host, directory, service)); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, configure := range setup {
			configure(host)
		}
	}
	return apkDormantServicesFixture(t, name, prepare)
}

func TestAPKRemovalAbsentServicesRetainExactIndependentScope(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			host, record, snapshot, original, archive := apkAbsentServicesFixture(t, name)
			witness, record := apkDormantServicesCapture(t, host, record, original)
			if witness.Schema != apkRemovalAbsentServicesSchema || witness.RunlevelLinks == nil || len(witness.RunlevelLinks) != 0 || witness.RecoveryAuthorized || witness.RuntimeServicesIncluded || witness.RuntimeRulesIncluded {
				t.Fatal("absent service projection invented retained services or authority", witness)
			}
			before, err := captureAPKRemovalHostAttributes(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := apkExecutionJSON(record)
			if err != nil {
				t.Fatal(err)
			}
			digest := apkTransitionDigest(raw)
			directory := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", digest)
			journal, err := createAPKRemovalKeeperJournalWithDormantServices(t.Context(), host, directory, record, snapshot, original, &archive, witness, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			journal, err = reopenAPKRemovalKeeperJournal(t.Context(), directory, digest)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = journal.Close() })
			retained, err := journal.readDormantServices()
			if err != nil || !reflect.DeepEqual(retained, witness) {
				t.Fatal("reopen changed absent scope", err)
			}
			if err := journal.revalidateDormantServicesSource(t.Context(), host, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			after, err := captureAPKRemovalHostAttributes(t.Context(), host)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("retention changed administrator or service state", err)
			}
			saved, err := readSystemTestFileAt(directory, "original.json")
			if err != nil || !bytes.Equal(saved, raw) {
				t.Fatal("retention rewrote original bytes", err)
			}
			if err := writeSystemTestFileAt(host, "etc/init.d/syswarden-core", []byte(openRCCoreService), 0755); err != nil {
				t.Fatal(err)
			}
			if err := journal.revalidateDormantServicesSource(t.Context(), host, func(context.Context) error { return nil }); err == nil {
				t.Fatal("later service publication was accepted as original absence")
			}
		})
	}
}

func TestAPKRemovalAbsentServicesRejectMixedOrReinterpretedInputs(t *testing.T) {
	for _, mutation := range []string{"service", "link", "missing-absence", "v1-schema", "runlevel-claim", "nil-runlevels"} {
		t.Run(mutation, func(t *testing.T) {
			host, record, _, original, _ := apkAbsentServicesFixture(t, "syswarden-base")
			witness, record := apkDormantServicesCapture(t, host, record, original)
			switch mutation {
			case "service":
				if err := writeSystemTestFileAt(host, "etc/init.d/syswarden-core", []byte(openRCCoreService), 0755); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.Symlink("../../init.d/syswarden-core", filepath.Join(host, "etc/runlevels/default/syswarden-core")); err != nil {
					t.Fatal(err)
				}
			case "missing-absence":
				for i, input := range witness.Inputs {
					if input.Path == "etc/init.d/syswarden-core" {
						witness.Inputs = append(witness.Inputs[:i], witness.Inputs[i+1:]...)
						break
					}
				}
			case "v1-schema":
				witness.Schema = apkRemovalDormantServicesSchema
			case "runlevel-claim":
				witness.RunlevelLinks = []string{"etc/runlevels/default/syswarden-core"}
			case "nil-runlevels":
				witness.RunlevelLinks = nil
			}
			if mutation == "service" || mutation == "link" {
				if _, err := captureAPKRemovalDormantServicesOnce(t.Context(), host, record, original); err == nil {
					t.Fatal("mixed source became an absent pair")
				}
			} else if err := validateAPKRemovalDormantServices(witness, record, original); err == nil {
				t.Fatal("altered scope or missing input was accepted")
			}
		})
	}
	host, record, _, original, _ := apkDormantServicesFixture(t, "syswarden-base")
	witness, record := apkDormantServicesCapture(t, host, record, original)
	witness.Schema = apkRemovalAbsentServicesSchema
	witness.RunlevelLinks = []string{}
	if err := validateAPKRemovalDormantServices(witness, record, original); err == nil {
		t.Fatal("old default-runlevel witness was relabelled as absent services")
	}
}

func TestAPKRemovalAbsentServicesPreserveRealManagerProjection(t *testing.T) {
	host, record, _, original, _ := apkAbsentServicesFixture(t, "syswarden-base", func(host string) {
		installAPKManagerFixture(t, host)
	})
	witness, record := apkDormantServicesCapture(t, host, record, original)
	before, err := apkExecutionJSON(witness)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := acquireAPKRemovalManagerCustody(t.Context(), host, record, witness, original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	if err := owner.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	view := owner.Record()
	if len(view.Mutexes) != 2 || view.ConsumerExclusion || view.RecoveryAuthorized {
		t.Fatal("manager acquisition widened authority", view)
	}
	after, err := apkExecutionJSON(witness)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("manager acquisition rewrote absence", err)
	}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, directory := range []string{"etc/init.d", "etc/runlevels/default"} {
			if _, err := os.Lstat(filepath.Join(host, directory, service)); !os.IsNotExist(err) {
				t.Fatal("manager acquisition created a service", err)
			}
		}
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Revalidate(t.Context()); err == nil {
		t.Fatal("closed manager retained authority")
	}
}
