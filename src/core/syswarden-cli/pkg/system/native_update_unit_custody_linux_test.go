//go:build linux

package system

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func nativeUnitCustodyFixture(t *testing.T) (nativeOpenRCObserver, *nativeUpdatePreparation, map[string]string, string, *nativeUpdateUnitCustody) {
	t.Helper()
	host, plan, values, dropin := nativeUpdateUnitFixture(t)
	plan.Format = packageFormatDEB
	plan.SourceContract = nativeUpdateProtocol
	plan.Original.ServiceDefinitions = []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}
	custody, err := holdNativeUpdateUnitCustodyAt(t.Context(), host.root, plan)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := custody.Close(); err != nil {
			t.Error(err)
		}
	})
	return host, plan, values, dropin, custody
}
func nativeUnitCustodyReplace(t *testing.T, host nativeOpenRCObserver, dropin string) {
	t.Helper()
	name := filepath.Join(host.root, strings.TrimPrefix(dropin, "/"))
	raw, err := os.ReadFile(name) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name, name+".dpkg-tmp"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, raw, 0644); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal(err)
	}
	if err := os.Chmod(name, 0644); err != nil {
		t.Fatal(err)
	} // #nosec G302 -- Preserve the synthetic signed vendor drop-in mode.
}
func TestNativeUpdateUnitCustodyAdmitsOnlyExactDpkgPostRemoveWindow(t *testing.T) {
	host, plan, values, dropin, custody := nativeUnitCustodyFixture(t)
	original := plan.Original
	for index, phase := range []string{"pre-remove", "pre-install"} {
		current := plan.Original
		if _, err := custody.normalize(t.Context(), phase, index, current); err != nil {
			t.Fatal(err)
		}
	}
	nativeUnitCustodyReplace(t, host, dropin)
	current := nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}}
	if err := attestNativeUpdateUnitEvidence(original, current, true); err == nil {
		t.Fatal("old comparator did not reproduce native .dpkg-tmp rejection")
	}
	normalized, err := custody.normalize(t.Context(), "post-remove", 2, current)
	if err != nil {
		t.Fatal(err)
	}
	if err := attestNativeUpdateUnitEvidence(original, normalized, true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, plan.Original) {
		t.Fatal("normalization changed original approved evidence")
	}
	if reflect.DeepEqual(current, normalized) {
		t.Fatal("fixture did not retain real temporary directory membership")
	}
	if err := os.Remove(filepath.Join(host.root, strings.TrimPrefix(dropin, "/")) + ".dpkg-tmp"); err != nil {
		t.Fatal(err)
	}
	final := nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}}
	normalized, err = custody.normalize(t.Context(), "post-install", 3, final)
	if err != nil {
		t.Fatal(err)
	}
	if err := attestNativeUpdateUnitEvidence(original, normalized, true); err != nil {
		t.Fatal(err)
	}
}
func TestNativeUpdatePostInvokeSourceChecksFinalUnitWithoutPostRemove(t *testing.T) {
	host, plan, values, dropin, original := nativeUnitCustodyFixture(t)
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	plan.SourceContract = nativeUpdateDEBPostInvokeSource
	custody, err := holdNativeUpdateUnitCustodyAt(t.Context(), host.root, plan)
	if err != nil || custody == nil {
		t.Fatal("missing reviewed original unit custody", err)
	}
	defer custody.Close()
	nativeUnitCustodyReplace(t, host, dropin)
	current := nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}}
	for _, phase := range []string{"post-remove", "post-install"} {
		if _, err := custody.normalize(t.Context(), phase, 2, current); err == nil {
			t.Fatal("unexpected callback or unspent backup accepted", phase)
		}
	}
	if err := os.Remove(filepath.Join(host.root, strings.TrimPrefix(dropin, "/")) + ".dpkg-tmp"); err != nil {
		t.Fatal(err)
	}
	final := nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}}
	normalized, err := custody.normalize(t.Context(), "post-install", 2, final)
	if err != nil {
		t.Fatal(err)
	}
	if err := attestNativeUpdateUnitEvidence(plan.Original, normalized, true); err != nil {
		t.Fatal(err)
	}
}

func TestNativeUpdateUnitCustodyRefusesUnprovenTemporaryFiles(t *testing.T) {
	for _, change := range []string{"unacknowledged", "wrong-phase", "backup-inode", "backup-bytes", "canonical-bytes", "canonical-old-inode", "wrong-basename", "extra-entry", "late-backup", "parent-replacement", "closed-custody"} {
		t.Run(change, func(t *testing.T) {
			host, plan, values, dropin, custody := nativeUnitCustodyFixture(t)
			nativeUnitCustodyReplace(t, host, dropin)
			name := filepath.Join(host.root, strings.TrimPrefix(dropin, "/"))
			backup := name + ".dpkg-tmp"
			phase, index := "post-remove", 2
			switch change {
			case "unacknowledged":
				index = 1
			case "wrong-phase":
				phase = "pre-install"
				index = 1
			case "backup-inode":
				raw, err := os.ReadFile(backup) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(backup); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(backup, raw, 0644); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			case "backup-bytes":
				if err := os.WriteFile(backup, []byte("[Service]\nUser=foreign\n"), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "canonical-bytes":
				if err := os.WriteFile(name, []byte("[Service]\nUser=foreign\n"), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "canonical-old-inode":
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(backup, name); err != nil {
					t.Fatal(err)
				}
			case "wrong-basename":
				if err := os.Rename(backup, name+".dpkg-old"); err != nil {
					t.Fatal(err)
				}
			case "extra-entry":
				if err := os.WriteFile(name+".foreign.dpkg-tmp", []byte("unrelated"), 0600); err != nil {
					t.Fatal(err)
				}
			case "late-backup":
				phase = "post-install"
				index = 3
			case "parent-replacement":
				parent := filepath.Dir(name)
				if err := os.Rename(parent, parent+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				for _, suffix := range []string{"", ".dpkg-tmp"} {
					raw, err := os.ReadFile(filepath.Join(parent+".original", filepath.Base(name)) + suffix) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(name+suffix, raw, 0644); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						t.Fatal(err)
					}
				}
			case "closed-custody":
				if err := custody.Close(); err != nil {
					t.Fatal(err)
				}
			}
			current := plan.Original
			// The ordinary observer already rejects this two-link canonical file.
			// Independently exercise the retained descriptor check as well.
			if change != "canonical-old-inode" {
				current = nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}}
			}
			normalized, err := custody.normalize(t.Context(), phase, index, current)
			if err == nil {
				err = attestNativeUpdateUnitEvidence(plan.Original, normalized, true)
			}
			if err == nil {
				t.Fatal("unproven native temporary mutation was admitted")
			}
		})
	}
}
func TestNativeUpdateUnitCustodyRefusesPreexistingNativeBackup(t *testing.T) {
	host, plan, values, dropin := nativeUpdateUnitFixture(t)
	plan.Format = packageFormatDEB
	plan.SourceContract = nativeUpdateProtocol
	plan.Original.ServiceDefinitions = []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}
	name := filepath.Join(host.root, strings.TrimPrefix(dropin, "/"))
	raw, err := os.ReadFile(name) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name+".dpkg-tmp", raw, 0644); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal(err)
	}
	custody, err := holdNativeUpdateUnitCustodyAt(t.Context(), host.root, plan)
	if custody != nil {
		if cleanupErr := custody.Close(); cleanupErr != nil {
			t.Error("private fixture cleanup:", cleanupErr)
		}
	}
	if err == nil {
		t.Fatal("preexisting native-shaped backup acquired custody")
	}
}

func TestNativeUpdateUnitCustodyRefusesLatePhaseSubstitution(t *testing.T) {
	for _, change := range []string{"backup-inode", "candidate-inode", "candidate-bytes", "extra-member"} {
		t.Run(change, func(t *testing.T) {
			host, plan, values, dropin, custody := nativeUnitCustodyFixture(t)
			nativeUnitCustodyReplace(t, host, dropin)
			current := nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}}
			name := filepath.Join(host.root, strings.TrimPrefix(dropin, "/"))
			backup := name + ".dpkg-tmp"
			_, err := custody.normalizeUsing(t.Context(), "post-remove", 2, current, func() error {
				switch change {
				case "backup-inode", "candidate-inode":
					selected := name
					if change == "backup-inode" {
						selected = backup
					}
					raw, err := os.ReadFile(selected) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil {
						return err
					}
					if err := os.Remove(selected); err != nil {
						return err
					}
					return os.WriteFile(selected, raw, 0644) // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				case "candidate-bytes":
					return os.WriteFile(name, []byte("[Service]\nUser=foreign\n"), 0644) // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				case "extra-member":
					return os.WriteFile(name+".foreign", []byte("unrelated"), 0600)
				}
				return nil
			})
			if err == nil {
				t.Fatal("late native phase substitution authorized acknowledgement")
			}
		})
	}
}
