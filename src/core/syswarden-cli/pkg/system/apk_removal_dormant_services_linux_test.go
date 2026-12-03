//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// These generated files and signed archives are component fixtures. The no-op
// guard exercises the API boundary, not installed manager/consumer exclusion.
func apkDormantServicesFixture(t *testing.T, name string, setup ...func(string)) (string, apkRemovalKeeperJournalRecord, *os.File, *apkRemovalHostEvidence, authenticatedAPKCandidate) {
	t.Helper()
	host, record, old, _, original := apkKeeperReleaseFixture(t, name)
	saved, err := readAPKRemovalOriginalSnapshot(old, record.Plan.SnapshotSHA256, record.Plan.Original)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Original.BootID, err = observeAPKRemovalKeeperBoot()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, digest, err := sealAPKRemovalOriginalSnapshot(record.Plan.Original, saved.World, saved.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	record.Plan.SnapshotSHA256 = digest
	for _, directory := range []string{"etc/init.d", "etc/conf.d", "etc/runlevels/default", "run/openrc/started"} {
		if err := mkdirAllSystemTestAt(host, directory, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range map[string]string{
		"etc/init.d/syswarden-core": openRCCoreService, "etc/init.d/syswarden-firewall": openRCFirewallService,
		"etc/rc.conf": "# Inert fixture configuration\nrc_cgroup_mode=\"unified\"\n", "run/openrc/softlevel": "default\n",
		"etc/init.d/administrator-service": "# Retained unrelated fixture service\n",
	} {
		mode := os.FileMode(0644)
		if strings.HasPrefix(path, "etc/init.d/") {
			mode = 0755
		}
		if err := os.WriteFile(filepath.Join(host, path), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(host, path), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, service := range []string{"syswarden-core", "syswarden-firewall", "administrator-service"} {
		if err := os.Symlink("../../init.d/"+service, filepath.Join(host, "etc/runlevels/default", service)); err != nil {
			t.Fatal(err)
		}
	}
	for _, configure := range setup {
		configure(host)
	}
	record.OriginalPayload, err = captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(record.OriginalPayload)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalPayloadSHA256 = apkTransitionDigest(raw)
	evidence, err := captureAPKRemovalHostAttributes(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = apkExecutionJSON(evidence)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalHostSHA256 = apkTransitionDigest(raw)
	return host, record, snapshot, evidence, original
}

func apkDormantServicesCapture(t *testing.T, host string, record apkRemovalKeeperJournalRecord, evidence *apkRemovalHostEvidence) (*apkRemovalDormantServices, apkRemovalKeeperJournalRecord) {
	t.Helper()
	witness, err := captureAPKRemovalDormantServices(t.Context(), host, record, evidence, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(witness)
	if err != nil {
		t.Fatal(err)
	}
	record.Schema = apkRemovalKeeperDormantJournalSchema
	record.OriginalDormantServicesSHA256 = apkTransitionDigest(raw)
	return witness, record
}

func TestAPKRemovalDormantServicesRetainProspectiveInputsAcrossReopen(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			host, record, snapshot, evidence, original := apkDormantServicesFixture(t, name)
			witness, record := apkDormantServicesCapture(t, host, record, evidence)
			before, err := captureAPKRemovalHostAttributes(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := apkExecutionJSON(record)
			if err != nil {
				t.Fatal(err)
			}
			digest := apkTransitionDigest(raw)
			name := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", digest)
			j, err := createAPKRemovalKeeperJournalWithDormantServices(t.Context(), host, name, record, snapshot, evidence, &original, witness, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = j.Close() })
			read, err := j.readDormantServices()
			if err != nil || !reflect.DeepEqual(read, witness) {
				t.Fatal("prospective inputs differ", err)
			}
			after, err := captureAPKRemovalHostAttributes(t.Context(), host)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("evidence retention changed service or administrator state", err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(host, "etc/runlevels/default/syswarden-core")); err != nil {
				t.Fatal(err)
			}
			j, err = reopenAPKRemovalKeeperJournal(t.Context(), name, digest)
			if err != nil {
				t.Fatal(err)
			}
			read, err = j.readDormantServices()
			if err != nil || !reflect.DeepEqual(read, witness) {
				t.Fatal("reopen changed original evidence", err)
			}
			if err := j.revalidateDormantServicesSource(t.Context(), host, func(context.Context) error { return nil }); err == nil {
				t.Fatal("changed live runlevel treated as retained original")
			}
			stored, err := readSystemTestFileAt(name, "original.json")
			if err != nil || !bytes.Equal(stored, raw) {
				t.Fatal("original record changed", err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, digest, original.keys)
			if err != nil || review == nil || !review.DormantServiceInputsRetained || review.DormantServiceInputsSHA256 != record.OriginalDormantServicesSHA256 || !review.RecoveryRequired || review.MutationAuthorized || review.RuntimeRulesRetained {
				t.Fatal("prospective retention invented runtime recovery authority", review, err)
			}
			if _, err := os.Lstat(filepath.Join(host, "etc/runlevels/default/syswarden-core")); !os.IsNotExist(err) {
				t.Fatal("read-only evidence synthesized a runlevel link", err)
			}
		})
	}
}

func TestAPKRemovalDormantServicesRejectUnprovenSource(t *testing.T) {
	for _, kind := range []string{"active", "pending", "pid", "daemon", "custom-definition", "configuration-override", "custom-runlevel", "alias", "scheduled", "wrong-boot", "wrong-host", "guard", "nil-guard", "guard-lost", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host, record, _, evidence, _ := apkDormantServicesFixture(t, "syswarden-base")
			guard := func(context.Context) error { return nil }
			ctx := t.Context()
			write := func(name, value string) {
				t.Helper()
				if err := mkdirAllSystemTestAt(host, filepath.Dir(name), 0755); err != nil {
					t.Fatal(err)
				}
				if err := writeSystemTestFileAt(host, name, []byte(value), 0644); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "active":
				if err := os.Symlink("/etc/init.d/syswarden-core", filepath.Join(host, "run/openrc/started/syswarden-core")); err != nil {
					t.Fatal(err)
				}
			case "pending":
				write("run/openrc/starting/syswarden-core", "pending\n")
			case "pid":
				write("run/syswarden-core.pid", "123\n")
			case "daemon":
				write("run/openrc/daemons/syswarden-core/001", "retained\n")
			case "custom-definition":
				write("etc/init.d/syswarden-core", "# Administrator service\n")
			case "configuration-override":
				write("etc/conf.d/syswarden-core", "command=/administrator\n")
			case "custom-runlevel":
				if err := mkdirAllSystemTestAt(host, "etc/runlevels/custom", 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../init.d/syswarden-core", filepath.Join(host, "etc/runlevels/custom/syswarden-core")); err != nil {
					t.Fatal(err)
				}
			case "alias":
				if err := os.Symlink("syswarden-core", filepath.Join(host, "etc/init.d/alternate")); err != nil {
					t.Fatal(err)
				}
			case "scheduled":
				write("run/openrc/scheduled/networking/syswarden-core", "pending\n")
			case "wrong-boot":
				record.Plan.Original.BootID = "11111111-1111-1111-1111-111111111111"
			case "wrong-host":
				record.OriginalHostSHA256 = strings.Repeat("f", 64)
			case "guard":
				guard = func(context.Context) error { return errors.New("independent exclusion unavailable") }
			case "nil-guard":
				guard = nil
			case "guard-lost":
				count := 0
				guard = func(context.Context) error {
					count++
					if count > 1 {
						return errors.New("independent exclusion lost")
					}
					return nil
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, err := captureAPKRemovalDormantServices(ctx, host, record, evidence, guard)
			if err == nil || got != nil {
				t.Fatal("unproven original service source accepted")
			}
		})
	}
}

func TestAPKRemovalDormantServicesRefuseLegacyAndChangedPublication(t *testing.T) {
	for _, kind := range []string{"legacy", "missing-witness", "changed-witness", "changed-source", "missing-guard"} {
		t.Run(kind, func(t *testing.T) {
			host, record, snapshot, evidence, original := apkDormantServicesFixture(t, "syswarden-base")
			witness, record := apkDormantServicesCapture(t, host, record, evidence)
			guard := func(context.Context) error { return nil }
			switch kind {
			case "legacy":
				record.Schema = apkRemovalKeeperReleaseJournalSchema
			case "missing-witness":
				witness = nil
			case "changed-witness":
				witness.Inputs = witness.Inputs[1:]
			case "changed-source":
				if err := os.Remove(filepath.Join(host, "etc/runlevels/default/syswarden-core")); err != nil {
					t.Fatal(err)
				}
			case "missing-guard":
				guard = nil
			}
			path := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", "refused-fixture")
			j, err := createAPKRemovalKeeperJournalWithDormantServices(t.Context(), host, path, record, snapshot, evidence, &original, witness, guard)
			if j != nil {
				_ = j.Close()
			}
			if err == nil {
				t.Fatal("unproven prospective evidence published")
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("refusal created journal debt", err)
			}
		})
	}
	host, old, original := apkKeeperReleaseCreate(t, "syswarden-base")
	if _, err := old.readDormantServices(); err == nil {
		t.Fatal("legacy original gained prospective service custody")
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, old.digest, original.keys)
	if err != nil || review.DormantServiceInputsRetained || review.DormantServiceInputsSHA256 != "" {
		t.Fatal("legacy review acquired a dormant-service claim", err)
	}
}

func TestAPKRemovalDormantServicesRejectInventedAuthority(t *testing.T) {
	for _, kind := range []string{"activation", "runtime-services", "runtime-rules", "foreign-plan", "foreign-host", "foreign-payload", "foreign-artifact", "runlevel", "missing-started-check", "missing-global-check", "changed-link", "changed-target", "duplicate-input"} {
		t.Run(kind, func(t *testing.T) {
			host, record, _, evidence, _ := apkDormantServicesFixture(t, "syswarden-base")
			witness, record := apkDormantServicesCapture(t, host, record, evidence)
			switch kind {
			case "activation":
				witness.RecoveryAuthorized = true
			case "runtime-services":
				witness.RuntimeServicesIncluded = true
			case "runtime-rules":
				witness.RuntimeRulesIncluded = true
			case "foreign-plan":
				witness.PlanSHA256 = strings.Repeat("f", 64)
			case "foreign-host":
				witness.HostSHA256 = strings.Repeat("f", 64)
			case "foreign-payload":
				witness.PayloadSHA256 = strings.Repeat("f", 64)
			case "foreign-artifact":
				witness.ArtifactSHA256 = strings.Repeat("f", 64)
			case "runlevel":
				witness.RunlevelLinks[0] = "etc/runlevels/custom/syswarden-core"
			case "missing-started-check", "missing-global-check", "changed-link", "changed-target":
				name := map[string]string{"missing-started-check": "run/openrc/started/syswarden-core", "missing-global-check": "etc/rc.conf", "changed-link": "etc/runlevels/default/syswarden-core", "changed-target": "etc/init.d/syswarden-core"}[kind]
				for i, entry := range witness.Inputs {
					if entry.Path == name {
						if strings.HasPrefix(kind, "missing-") {
							witness.Inputs = append(witness.Inputs[:i], witness.Inputs[i+1:]...)
						} else {
							witness.Inputs[i].ContentSHA256 = strings.Repeat("f", 64)
						}
						break
					}
				}
			case "duplicate-input":
				witness.Inputs = append(witness.Inputs, witness.Inputs[0])
			}
			if err := validateAPKRemovalDormantServices(witness, record, evidence); err == nil {
				t.Fatal("invented authority or altered original input accepted")
			}
		})
	}
}

func TestAPKRemovalDormantServicesPreserveDebtWhenPublicationLosesCustody(t *testing.T) {
	for _, kind := range []string{"source", "guard"} {
		t.Run(kind, func(t *testing.T) {
			host, record, snapshot, evidence, original := apkDormantServicesFixture(t, "syswarden-base")
			witness, record := apkDormantServicesCapture(t, host, record, evidence)
			raw, err := apkExecutionJSON(record)
			if err != nil {
				t.Fatal(err)
			}
			digest := apkTransitionDigest(raw)
			name := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", digest)
			count := 0
			guard := func(context.Context) error {
				count++
				if count < 4 {
					return nil
				}
				if kind == "guard" {
					return errors.New("independent manager exclusion was lost during retention")
				}
				return writeSystemTestFileAt(host, "etc/init.d/syswarden-core", []byte("# Administrator replacement during retention\n"), 0755)
			}
			j, err := createAPKRemovalKeeperJournalWithDormantServices(t.Context(), host, name, record, snapshot, evidence, &original, witness, guard)
			if j != nil {
				_ = j.Close()
			}
			if err == nil || count < 4 {
				t.Fatal("publication returned without checking continued exclusion", err)
			}
			stored, err := readSystemTestFileAt(name, "original.json")
			if err != nil || !bytes.Equal(stored, raw) {
				t.Fatal("failed publication discarded or changed original evidence", err)
			}
			review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, digest, original.keys)
			if err != nil || review == nil || !review.RecoveryRequired || review.MutationAuthorized || !review.DormantServiceInputsRetained {
				t.Fatal("failed publication lost its explicit recovery debt", review, err)
			}
			if kind == "source" {
				current, err := readSystemTestFileAt(host, "etc/init.d/syswarden-core")
				if err != nil || string(current) != "# Administrator replacement during retention\n" {
					t.Fatal("failed publication changed administrator replacement", err)
				}
			}
		})
	}
}

func TestAPKRemovalDormantServicesRefuseAlteredDurableWitness(t *testing.T) {
	host, record, snapshot, evidence, original := apkDormantServicesFixture(t, "syswarden-base")
	witness, record := apkDormantServicesCapture(t, host, record, evidence)
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(raw)
	name := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", digest)
	j, err := createAPKRemovalKeeperJournalWithDormantServices(t.Context(), host, name, record, snapshot, evidence, &original, witness, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(name, apkRemovalDormantServicesLeaf)
	if err := os.Chmod(leaf, 0600); err != nil {
		t.Fatal(err)
	}
	witness.RuntimeServicesIncluded = true
	changed, err := apkExecutionJSON(witness)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leaf, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(leaf, 0400); err != nil {
		t.Fatal(err)
	}
	if reopened, err := reopenAPKRemovalKeeperJournal(t.Context(), name, digest); err == nil || reopened != nil {
		if reopened != nil {
			_ = reopened.Close()
		}
		t.Fatal("changed durable witness accepted")
	}
	stored, err := readSystemTestFileAt(name, "original.json")
	if err != nil || !bytes.Equal(stored, raw) {
		t.Fatal("refusal rewrote original evidence", err)
	}
}
