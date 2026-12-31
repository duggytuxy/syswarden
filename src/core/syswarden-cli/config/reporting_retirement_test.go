package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syswarden-cli/pkg/sshselection"
	"testing"

	"golang.org/x/sys/unix"
)

// Replace the fresh fixture with an independent v4 inode. Overwriting a
// generated v5 inode in place would leave a stale creation attribute.
func writeV4ReportingFixture(path string, content []byte, mode os.FileMode) error {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.WriteFile(".v4-reporting-fixture", content, mode); err != nil {
		return err
	}
	return dir.Rename(".v4-reporting-fixture", filepath.Base(path))
}

const reportingSentinel = "synthetic-reporting-value"

func TestRetiredReportingPreservesUnrelatedTOMLBytes(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"canonical", "# keep\n[integrations.abuseipdb]\nenabled = true\napi_key = 'old'\n[other]\napi_key='keep'\n", "# keep\n[other]\napi_key='keep'\n"},
		{"disabled", "[integrations.abuseipdb]\nenabled=false\napi_key='old'", ""},
		{"quoted", "[\"integrations\".\"abuse\\u0069pdb\"]\r\n  api_key = 'old'\r\n# kept\r\n", "# kept\r\n"},
		{"dotted", "integrations.abuseipdb.enabled = false\n# comment\nintegrations.abuseipdb.api_key = \"old\"\n", "# comment\n"},
		{"multiline", "[integrations]\nabuseipdb.api_key = '''first\nlast'''\n# keep\n", "[integrations]\n# keep\n"},
		{"inline", "[integrations]\nabuseipdb = { enabled = true, api_key = 'old' }\n[other]\na = 3\n", "[integrations]\n[other]\na = 3\n"},
		{"parent inline", "integrations = { ha = {enabled = false}, abuseipdb = {api_key = 'old'} }\n", "integrations = { ha = {enabled = false}}\n"},
		{"blank", "[integrations.abuseipdb]\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := removeRetiredReportingAssignments([]byte(tc.input))
			if err != nil || !changed || string(got) != tc.want {
				t.Fatal("retirement did not preserve unrelated source bytes", err)
			}
			retry, changed, err := removeRetiredReportingAssignments(got)
			if err != nil || changed || string(retry) != tc.want {
				t.Fatal("clean configuration was changed on retry", err)
			}
		})
	}
}

func TestRetiredReportingMigratesFlatInputWithoutCopyingCredential(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	work := t.TempDir()
	source := filepath.Join(work, "syswarden-auto.conf")
	target := filepath.Join(work, "config")
	raw := migrationFixture + "\nSYSWARDEN_ENABLE_ABUSE=y\nSYSWARDEN_ABUSE_API_KEY=" + reportingSentinel + "\n"
	if err := writeV4ReportingFixture(source, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	m := Migrator{SourcePath: source, OutputDir: target}
	values, err := m.ParseFromMemory(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range values {
		if retiredReportingLegacyKey(name) || strings.Contains(value, reportingSentinel) {
			t.Fatal("retired value escaped the legacy importer")
		}
	}
	if err := ParseConfigForInspection(source); !errors.Is(err, errRetiredReporting) {
		t.Fatal("live flat configuration accepted retired settings")
	}
	m.DryRun = true
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run published migration output")
	}
	m.DryRun = false
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	original, err := readModuleFixture(source + ".migrated")
	if err != nil || string(original) != raw {
		t.Fatal("the existing retention policy did not preserve the private rollback source")
	}
	for _, content := range intentFixtureFiles(t, target) {
		if strings.Contains(content, reportingSentinel) || strings.Contains(content, retiredReporter) {
			t.Fatal("retired configuration escaped into migration output")
		}
	}
	if err := ParseConfigForInspection(target); err != nil || !GlobalConfig.SiemEnabled || !GlobalConfig.EnableWebhook || !GlobalConfig.HAEnabled {
		t.Fatal("migration changed unrelated integration choices", err)
	}
}

func TestRetiredReportingModularMigrationAndRetry(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	before := intentFixtureFiles(t, root)
	master := filepath.Join(root, "config.toml")
	wanted := "[user]\nprofile_name='operator'\n"
	old := "\n[integrations.abuseipdb]\napi_key='" + reportingSentinel + "'\nenabled=false\n"
	if err := writeV4ReportingFixture(master, []byte(before[master]+old), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeV4ReportingFixture(user, []byte(wanted+old), 0600); err != nil {
		t.Fatal(err)
	}
	initial := intentFixtureFiles(t, root)
	if _, err := CaptureActivationPolicy(t.Context(), root); !errors.Is(err, errRetiredReporting) {
		t.Fatal("retired credential reached approval")
	}
	if err := ReviewRetiredReportingConfiguration(root); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(initial, intentFixtureFiles(t, root)) {
		t.Fatal("review changed installed files")
	}
	if err := RemoveRetiredReportingConfiguration(root); err != nil {
		t.Fatal(err)
	}
	before[master] += "\n"
	before[user] = wanted + "\n"
	if !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
		t.Fatal("retirement changed unrelated policy or left unwanted data")
	}
	info, err := os.Lstat(user)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareInstallationConfiguration(root); err != nil {
		t.Fatal(err)
	}
	next, err := os.Lstat(user)
	if err != nil || !os.SameFile(info, next) {
		t.Fatal("restart replaced a clean module")
	}
	if _, err := CaptureActivationPolicy(t.Context(), root); err != nil {
		t.Fatal(err)
	}
}

func TestRetiredReportingRefusesMalformedOrUnrelatedInputBeforeWriting(t *testing.T) {
	root, user := initializedUserModule(t)
	master := filepath.Join(root, "config.toml")
	raw := intentFixtureFiles(t, root)[master]
	if err := writeV4ReportingFixture(master, []byte(raw+"\n[integrations.abuseipdb]\nenabled=true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"integrations = { abuseipdb.api_key='VALUE', abuseipdb.extra=true }",
		"integrations = { 'abuseipdb.api_key'='VALUE', abuseipdb.enabled=true }",
		"[[integrations]]\nabuseipdb.api_key='VALUE'",
		"[[integrations.abuseipdb]]\napi_key='VALUE'",
		"[Integrations.abuseipdb]\napi_key='VALUE'",
		"[integrations.AbuseIPDB]\napi_key='VALUE'",
		"[integrations.abuseipdb]\nextra='VALUE'",
		"[integrations.abuseipdb]\napi_key=['VALUE']",
		"[integrations.abuseipdb]\napi_key='VALUE'\napi_key='VALUE'",
		"[integrations.abuseipdb]\nenabled='VALUE'",
		"SYSWARDEN_ABUSE_API_KEY='VALUE'",
		"'integrations.abuseipdb.api_key'='VALUE'",
		"[integrations]\n'abuseipdb.api_key'='VALUE'",
	} {
		if err := writeV4ReportingFixture(user, []byte(strings.ReplaceAll(input, "VALUE", reportingSentinel)), 0600); err != nil {
			t.Fatal(err)
		}
		initial := intentFixtureFiles(t, root)
		for _, run := range []func(string) error{ReviewRetiredReportingConfiguration, RemoveRetiredReportingConfiguration} {
			err := run(root)
			if err == nil || strings.Contains(err.Error(), reportingSentinel) || !reflect.DeepEqual(initial, intentFixtureFiles(t, root)) {
				t.Fatal("ambiguous migration wrote a file or disclosed a value")
			}
		}
	}
}

func TestRetiredReportingRefusesPendingEditMigrationAndHardLink(t *testing.T) {
	for _, name := range []string{moduleEditIntentName, migrationMarkerName, "hard-link"} {
		t.Run(name, func(t *testing.T) {
			root, user := initializedUserModule(t)
			if err := writeV4ReportingFixture(user, []byte("[integrations.abuseipdb]\nenabled=true\n"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, name)
			if name == "hard-link" {
				if err := os.Link(user, path); err != nil {
					t.Fatal(err)
				}
			} else if err := writeV4ReportingFixture(path, []byte("pending"), 0600); err != nil {
				t.Fatal(err)
			}
			initial := intentFixtureFiles(t, root)
			if err := RemoveRetiredReportingConfiguration(root); err == nil || !reflect.DeepEqual(initial, intentFixtureFiles(t, root)) {
				t.Fatal("ambiguous ownership or pending operation allowed migration")
			}
		})
	}
}

func TestRetiredReportingV4TemplatesRemainRecognizable(t *testing.T) {
	variants, err := DefaultModularFileVariants("/etc/syswarden/config")
	if err != nil {
		t.Fatal(err)
	}
	const name = "modules/40-integrations.toml"
	for _, raw := range [][]byte{historicalDefaultModelsV4028, historicalDefaultModelsV4104} {
		var original map[string]string
		if err := json.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		clean, changed, err := removeRetiredReportingAssignments([]byte(original[name]))
		if err != nil || !changed || !slices.Contains(variants[name], original[name]) || !slices.Contains(variants[name], string(clean)) {
			t.Fatal("historical or cleaned default is no longer covered")
		}
	}
}

func TestRetiredReportingBlocksEditorAndEnvironmentLookups(t *testing.T) {
	root, _ := initializedUserModule(t)
	before := intentFixtureFiles(t, root)
	for _, raw := range []string{"[integrations.abuseipdb]\nenabled=true", "[integrations.abuseipdb]\napi_key='VALUE'", "[integrations.abuseipdb]\nenabled=false\napi_key=''"} {
		if err := WriteValidatedUserModule(root, []byte(strings.ReplaceAll(raw, "VALUE", reportingSentinel))); err == nil || strings.Contains(err.Error(), reportingSentinel) {
			t.Fatal("editor accepted or exposed a retired key")
		}
	}
	t.Setenv("SYSWARDEN_INTEGRATIONS_ABUSEIPDB_API_KEY", reportingSentinel)
	t.Setenv("SYSWARDEN_ABUSE_API_KEY", reportingSentinel)
	for _, key := range []string{"integrations.abuseipdb.api_key", "INTEGRATIONS-ABUSEIPDB_API_KEY", "abuse_api_key", "abuse.api.key"} {
		value, present, err := GetValidatedModularValue(root, key)
		if value != "" || present || err != nil {
			t.Fatal("obsolete setting remained queryable")
		}
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
		t.Fatal("refused edits changed disk state")
	}
}

func TestRetiredReportingParentQueryDiscardsHistoricalDefaults(t *testing.T) {
	root, user := initializedUserModule(t)
	content := "[integrations.abuseipdb]\napi_key=''\nenabled=false\n[integrations.webhooks]\nenabled=true\ndiscord_url='https://fixture.invalid/notify'\n"
	if err := writeV4ReportingFixture(user, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYSWARDEN_INTEGRATIONS_ABUSEIPDB_API_KEY", reportingSentinel)
	value, present, err := GetValidatedModularValue(root, "integrations")
	if err != nil || !present || strings.Contains(value, retiredReporter) || strings.Contains(value, reportingSentinel) {
		t.Fatal("parent lookup restored a retired key")
	}
	var result map[string]map[string]any
	if err := json.Unmarshal([]byte(value), &result); err != nil || result["webhooks"]["enabled"] != true {
		t.Fatal("sanitized parent lookup lost a supported sibling")
	}
	assertFileContent(t, user, content)
}

func TestRetiredReportingPreservesOriginalCustody(t *testing.T) {
	root, user := initializedUserModule(t)
	content := "[integrations.abuseipdb]\nenabled=true\n"
	if err := writeV4ReportingFixture(user, []byte(migratedDefaultsHeader+content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRetiredReportingConfiguration(root); err == nil {
		t.Fatal("rewrote a declared historical migration default")
	}
	assertFileContent(t, user, migratedDefaultsHeader+content)
	if err := writeV4ReportingFixture(user, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := holdConfigurationPublication(root, info)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if err := RemoveRetiredReportingConfiguration(root); err == nil {
		t.Fatal("published into an active configuration transaction")
	}
	assertFileContent(t, user, content)
}

func TestRetiredReportingRefusesStaleOrigin(t *testing.T) {
	for _, name := range []string{userModuleName, "98-extra.toml"} {
		t.Run(name, func(t *testing.T) {
			root, _ := initializedUserModule(t)
			user := filepath.Join(root, "modules", name)
			input := "[integrations.abuseipdb]\nenabled=true\n"
			if err := writeV4ReportingFixture(user, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			dir, err := os.OpenRoot(filepath.Dir(user))
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			file, err := dir.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if err := unix.Fsetxattr(int(file.Fd()), migrationOriginAttribute, []byte("invalid-original"), unix.XATTR_CREATE); err != nil {
				if migrationOriginUnavailable(err) {
					t.Skip("fixture filesystem does not support creation attributes")
				}
				t.Fatal(err)
			}
			if err := RemoveRetiredReportingConfiguration(root); err == nil {
				t.Fatal("retired stale original creation evidence")
			}
			assertFileContent(t, user, input)
		})
	}
}

func TestRetiredReportingNeverRepairsDedicatedSSHModule(t *testing.T) {
	root, _ := initializedUserModule(t)
	master := filepath.Join(root, "config.toml")
	original, err := readModuleFixture(master)
	if err != nil {
		t.Fatal(err)
	}
	input := "[integrations.abuseipdb]\nenabled=true\n"
	if err := writeV4ReportingFixture(master, append(original, []byte("\n"+input)...), 0600); err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(root, sshselection.ModulePath)
	if err := writeV4ReportingFixture(ssh, []byte("[ssh]\nhardening='disabled'\n"+input), 0600); err != nil {
		t.Fatal(err)
	}
	before := intentFixtureFiles(t, root)
	for _, run := range []func(string) error{ReviewRetiredReportingConfiguration, RemoveRetiredReportingConfiguration} {
		if err := run(root); err == nil || !strings.Contains(err.Error(), "dedicated SSH") || !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
			t.Fatal("dedicated SSH module entered reporting retirement or a preceding change was published")
		}
	}
}

func TestRetiredReportingRechecksLifecycleBeforePublish(t *testing.T) {
	root, user := initializedUserModule(t)
	input := "[integrations.abuseipdb]\nenabled=true\n"
	if err := writeV4ReportingFixture(user, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	before := intentFixtureFiles(t, root)
	blocked := errors.New("lifecycle state changed")
	checks := 0
	err := RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error {
		checks++
		if checks >= 2 {
			return blocked
		}
		return nil
	})
	if !errors.Is(err, blocked) || !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
		t.Fatal("late lifecycle refusal published a change", err)
	}
}

func TestRetiredReportingInvalidValuesAreNeverReturned(t *testing.T) {
	for _, key := range []string{"SYSWARDEN_ABUSE_API_KEY", "SYSWARDEN_INTEGRATIONS_ABUSEIPDB_API_KEY"} {
		m := Migrator{}
		values, err := m.ParseFromMemory(key + "='" + reportingSentinel + "\nSYSWARDEN_ENABLE_WEBHOOK=y\n")
		if !errors.Is(err, errAmbiguousReporting) || values != nil || strings.Contains(err.Error(), reportingSentinel) {
			t.Fatal("malformed legacy input was retained or exposed")
		}
		values, err = m.ParseFromMemory(key + "='" + reportingSentinel + "'\nSYSWARDEN_ENABLE_WEBHOOK=y\n")
		if err != nil || len(values) != 1 || values["SYSWARDEN_ENABLE_WEBHOOK"] != "y" {
			t.Fatal("migration retained an obsolete alias or altered a supported value")
		}
	}
	invalid := "[integrations.abuseipdb]\napi_key = '" + reportingSentinel + "'\napi_key = 'duplicate'\n"
	if _, err := parseTOMLDocument([]byte(invalid), "config.toml"); err == nil || strings.Contains(err.Error(), reportingSentinel) {
		t.Fatal("malformed TOML was accepted or disclosed a value")
	}
}

func TestRetiredReportingRefusesIncompleteExchange(t *testing.T) {
	for _, target := range []string{"config.toml", "modules/40-integrations.toml"} {
		t.Run(target, func(t *testing.T) {
			root, _ := initializedUserModule(t)
			// A crash after exchange may leave an old credential only in the
			// private stage. Never infer ownership or report a clean migration.
			stage := filepath.Join(root, filepath.Dir(target), "."+filepath.Base(target)+".tmp-"+strings.Repeat("c", 32))
			if err := writeV4ReportingFixture(stage, []byte(reportingSentinel), 0600); err != nil {
				t.Fatal(err)
			}
			for _, run := range []func(string) error{ReviewRetiredReportingConfiguration, RemoveRetiredReportingConfiguration} {
				err := run(root)
				if err == nil || !strings.Contains(err.Error(), "pending configuration stage") || strings.Contains(err.Error(), reportingSentinel) {
					t.Fatal("retained configuration input was overlooked or disclosed")
				}
				assertFileContent(t, stage, reportingSentinel)
			}
		})
	}
}

func TestRetiredReportingRejectsFoldedParentAndChild(t *testing.T) {
	for _, table := range []string{`["\u0130ntegrations".abuseipdb]`, `[integrations."abuse\u0130pdb"]`} {
		root, user := initializedUserModule(t)
		content := table + "\napi_key='" + reportingSentinel + "'\n"
		if err := writeV4ReportingFixture(user, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if value, ok, err := GetValidatedModularValue(root, "integrations"); err == nil || ok || value != "" || strings.Contains(err.Error(), reportingSentinel) {
			t.Fatal("a normalized historical key reached the parent lookup")
		}
		if err := RemoveRetiredReportingConfiguration(root); !errors.Is(err, errAmbiguousReporting) {
			t.Fatal("noncanonical table authorized a rewrite")
		}
		assertFileContent(t, user, content)
	}
}

func TestHistoricalAdmissionDoesNotEchoInvalidInput(t *testing.T) {
	root, user := initializedUserModule(t)
	raw := "[integrations.abuseipdb]\n'" + reportingSentinel + "'=1\n'" + reportingSentinel + "'=2\n"
	if err := writeV4ReportingFixture(user, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	err := CheckHistoricalNativeThreatList(t.Context(), root, filepath.Join(root, "syswarden-auto.conf"))
	if err == nil || !strings.Contains(err.Error(), "invalid syntax at line") || strings.Contains(err.Error(), reportingSentinel) {
		t.Fatal("historical admission did not return a position-only syntax diagnostic")
	}
	assertFileContent(t, user, raw)
}

func TestRetirementRefusesASecondStageDuringExchange(t *testing.T) {
	for _, target := range []string{"config.toml", "modules/" + userModuleName} {
		for _, phase := range []string{"review", "before publication", "after exchange"} {
			t.Run(target+"/"+phase, func(t *testing.T) {
				root, user := initializedUserModule(t)
				const keep = "[user]\nprofile_name='operator'\n"
				original := keep + "[integrations." + retiredReporter + "]\nenabled=true\napi_key='" + reportingSentinel + "'\n"
				if err := writeV4ReportingFixture(user, []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
				before := intentFixtureFiles(t, root)
				stage := filepath.Join(root, filepath.Dir(target), "."+filepath.Base(target)+".tmp-"+strings.Repeat("c", 32))
				observed := false
				err := RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error {
					if observed {
						return nil
					}
					state := intentFixtureFiles(t, root)
					staged := len(state) > len(before)
					if phase == "review" && staged || phase == "before publication" && (!staged || state[user] != original) ||
						phase == "after exchange" && state[user] != keep {
						return nil
					}
					observed = true
					return writeV4ReportingFixture(stage, []byte(reportingSentinel), 0600)
				})
				if !observed || err == nil || !strings.Contains(err.Error(), "pending configuration stage") || strings.Contains(err.Error(), reportingSentinel) {
					t.Fatal("late private stage ignored or disclosed")
				}
				before[stage] = reportingSentinel
				if !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
					t.Fatal("interrupted exchange changed the original or the unrelated private stage")
				}
				if err := ReviewRetiredReportingConfiguration(root); err == nil || strings.Contains(err.Error(), reportingSentinel) {
					t.Fatal("reopened review accepted an unresolved restore or exposed private data")
				}
				// Model independently reviewed private retention outside active configuration.
				backup := filepath.Join(filepath.Dir(root), "private-original")
				if err := os.Rename(stage, backup); err != nil {
					t.Fatal(err)
				}
				if err := RemoveRetiredReportingConfiguration(root); err != nil {
					t.Fatal(err)
				}
				assertFileContent(t, backup, reportingSentinel)
				assertFileContent(t, user, keep)
				if _, err := CaptureActivationPolicy(t.Context(), root); err != nil {
					t.Fatal("clean policy failed to reopen", err)
				}
			})
		}
	}
}

func TestRetiredReportingReloadPreservesLastPolicyDuringRecovery(t *testing.T) {
	for _, target := range []string{"config.toml", "modules/" + userModuleName} {
		t.Run(target, func(t *testing.T) {
			preserveOperatorPolicyGlobals(t)
			root, user := initializedUserModule(t)
			if err := ParseConfig(root); err != nil {
				t.Fatal(err)
			}
			before := GlobalConfig
			stage := filepath.Join(root, filepath.Dir(target), "."+filepath.Base(target)+".tmp-"+strings.Repeat("a", 32))
			old := "[integrations." + retiredReporter + "]\napi_key='" + reportingSentinel + "'\n"
			if err := writeV4ReportingFixture(stage, []byte(old), 0600); err != nil {
				t.Fatal(err)
			}
			const active = "[network]\ninterfaces='sw0'\n"
			if err := writeV4ReportingFixture(user, []byte(active), 0600); err != nil {
				t.Fatal(err)
			}
			if err := ParseConfig(root); err == nil || !strings.Contains(err.Error(), "pending configuration stage") {
				t.Fatal("reload ignored private stage")
			}
			state := CurrentLoadState()
			if !state.Degraded || GlobalConfig != before || strings.Contains(state.Error, reportingSentinel) {
				t.Fatal("reload replaced the last valid snapshot or disclosed the previous credential")
			}
			assertFileContent(t, stage, old)
			assertFileContent(t, user, active)
			backup := filepath.Join(filepath.Dir(root), "private-original")
			if err := os.Rename(stage, backup); err != nil {
				t.Fatal(err)
			}
			if err := ParseConfig(root); err != nil || CurrentLoadState().Degraded || GlobalConfig.Interfaces != "sw0" {
				t.Fatal("recovered policy did not reload", err)
			}
			assertFileContent(t, backup, old)
		})
	}
}

func TestRetiredReportingStageStopsOrdinaryModuleEdits(t *testing.T) {
	for _, target := range []string{"config.toml", "modules/" + userModuleName} {
		for _, phase := range []string{"begin", "prepare", "direct write", "reviewed", "before exchange", "after exchange"} {
			t.Run(target+"/"+phase, func(t *testing.T) {
				root, edit, before, info := proposalFixture(t)
				live := filepath.Join(root, "modules", userModuleName)
				stage := filepath.Join(root, filepath.Dir(target), "."+filepath.Base(target)+".tmp-"+strings.Repeat("a", 32))
				observed := false
				displace := func() {
					t.Helper()
					if err := writeV4ReportingFixture(stage, []byte(reportingSentinel), 0600); err != nil {
						t.Fatal(err)
					}
					observed = true
				}
				const candidate = "[user]\nprofile_name = \"Reviewed\"\n"
				originals := intentFixtureFiles(t, root)
				var err error
				switch phase {
				case "begin":
					displace()
					edit, err = BeginUserModuleEdit(t.Context(), root)
					if edit != nil {
						t.Fatal("opened an editor during recovery")
					}
				case "prepare":
					displace()
					var proposal *ModuleProposal
					proposal, err = edit.Prepare(t.Context(), []byte(candidate))
					if proposal != nil {
						t.Fatal("issued an approval during recovery")
					}
				case "direct write":
					displace()
					err = WriteValidatedUserModule(root, []byte(candidate))
				default:
					proposal := prepareProfileProposal(t, edit)
					if phase == "reviewed" {
						displace()
					}
					err = proposal.Publish(t.Context(), proposal.Review().ApprovalID, func() error {
						if !observed {
							files := intentFixtureFiles(t, root)
							if phase == "before exchange" && len(files) > len(originals) ||
								phase == "after exchange" && files[live] == candidate {
								displace()
							}
						}
						return nil
					})
					if retry := proposal.Publish(t.Context(), proposal.Review().ApprovalID, func() error { return nil }); retry == nil || !strings.Contains(retry.Error(), "already consumed") {
						t.Fatal("refusal left approval reusable")
					}
				}
				if !observed || err == nil || !strings.Contains(err.Error(), "pending configuration stage") || strings.Contains(err.Error(), reportingSentinel) {
					t.Fatal("ordinary configuration edit ignored or exposed private recovery data")
				}
				assertUserUnchanged(t, root, before, info)
				originals[stage] = reportingSentinel
				if !reflect.DeepEqual(originals, intentFixtureFiles(t, root)) {
					t.Fatal("configuration edit changed unrelated files or recovery data")
				}
				backup := filepath.Join(filepath.Dir(root), "private-original")
				if err := os.Rename(stage, backup); err != nil {
					t.Fatal(err)
				}
				fresh, err := BeginUserModuleEdit(t.Context(), root)
				if err != nil {
					t.Fatal(err)
				}
				proposal := prepareProfileProposal(t, fresh)
				if err := proposal.Publish(t.Context(), proposal.Review().ApprovalID, func() error { return nil }); err != nil {
					t.Fatal("fresh review failed after recovery", err)
				}
				assertFileContent(t, backup, reportingSentinel)
				assertFileContent(t, live, candidate)
			})
		}
	}
}

func TestRetiredReportingDirectWriteKeepsStageChecksWithOptionalCallbacks(t *testing.T) {
	for _, phase := range []string{"before", "guard", "after", "no callbacks"} {
		t.Run(phase, func(t *testing.T) {
			root, live := initializedUserModule(t)
			original, expected, err := readUserModuleIdentity(root)
			if err != nil {
				t.Fatal(err)
			}
			stage := filepath.Join(root, ".config.toml.tmp-"+strings.Repeat("c", 32))
			displace := func() error {
				return writeV4ReportingFixture(stage, []byte(reportingSentinel), 0600)
			}
			var before, guard, after func() error
			switch phase {
			case "before":
				before = displace
			case "guard":
				guard = displace
			case "after":
				after = displace
			}
			const candidate = "[user]\nprofile_name='reviewed'\n"
			err = replaceValidatedUserModule(filepath.Dir(live), userModuleName, []byte(candidate), expected, before, guard, after)
			if phase == "no callbacks" {
				if err != nil {
					t.Fatal(err)
				}
				assertFileContent(t, live, candidate)
				return
			}
			if err == nil || !strings.Contains(err.Error(), "pending configuration stage") || strings.Contains(err.Error(), reportingSentinel) {
				t.Fatal("late private stage ignored or disclosed")
			}
			assertUserUnchanged(t, root, original, expected.info)
			assertFileContent(t, stage, reportingSentinel)
		})
	}
}

func TestRetiredReportingMigratesInlineDottedFields(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	const sibling = "webhooks = { enabled = true, discord_url = 'https://fixture.invalid/a,b' }"
	const secret = "abuseipdb.api_key = '" + reportingSentinel + "'"
	const enabled = "abuseipdb.enabled = true"
	for _, tc := range []struct{ name, fields, want string }{
		{"first", enabled + "," + secret + "," + sibling, sibling},
		{"separated", secret + "," + sibling + "," + enabled, sibling},
		{"last", sibling + "," + enabled + "," + secret, sibling},
		{"alone", enabled + "," + secret, ""},
		{"quoted", sibling + ",\"abuse\\u0069pdb\".api_key = '" + reportingSentinel + "'", sibling},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, user := initializedUserModule(t)
			wrap := func(fields string) string {
				return "integrations = {" + fields + "} # retained\n[user]\nprofile_name='operator'\n"
			}
			raw := wrap(tc.fields)
			if err := writeV4ReportingFixture(user, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if err := ReviewRetiredReportingConfiguration(root); err != nil {
				t.Fatal(err)
			}
			assertFileContent(t, user, raw)
			for range 2 {
				if err := RemoveRetiredReportingConfiguration(root); err != nil {
					t.Fatal(err)
				}
				assertFileContent(t, user, wrap(tc.want))
				if err := ParseConfig(root); err != nil || GlobalConfig.EnableWebhook != (tc.want != "") {
					t.Fatal("restart lost unrelated integration settings", err)
				}
			}
		})
	}
}

func TestRetiredReportingValidatesProjectedRestart(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	before := GlobalConfig
	master := filepath.Join(root, "config.toml")
	base := intentFixtureFiles(t, root)[master]
	retired := "\n[integrations." + retiredReporter + "]\nenabled=true\napi_key='" + reportingSentinel + "'\n"
	if err := writeV4ReportingFixture(master, []byte(base+retired), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "modules", "98-extra.toml")
	const invalid = "[core]\nssh_port='70000'\n"
	const good = "[network]\ninterfaces='sw0'\n"
	for _, change := range []string{"untouched", "edited"} {
		sibling, override := invalid, good
		if change == "edited" {
			sibling, override = good, invalid
		}
		if err := writeV4ReportingFixture(other, []byte(sibling), 0600); err != nil {
			t.Fatal(err)
		}
		if err := writeV4ReportingFixture(user, []byte(override+retired), 0600); err != nil {
			t.Fatal(err)
		}
		files := intentFixtureFiles(t, root)
		for _, run := range []func(string) error{ReviewRetiredReportingConfiguration, RemoveRetiredReportingConfiguration} {
			err := run(root)
			if err == nil || !strings.Contains(err.Error(), "valid merged policy") || strings.Contains(err.Error(), reportingSentinel) ||
				strings.Contains(err.Error(), "70000") || GlobalConfig != before || !reflect.DeepEqual(files, intentFixtureFiles(t, root)) {
				t.Fatal("invalid merged restart was published or exposed private configuration", change)
			}
		}
	}
	const corrected = "[core]\nssh_port='2222'\n"
	if err := writeV4ReportingFixture(user, []byte(corrected+retired), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReviewRetiredReportingConfiguration(root); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRetiredReportingConfiguration(root); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, master, base+"\n")
	assertFileContent(t, user, corrected+"\n")
	assertFileContent(t, other, good)
	if err := ParseConfig(root); err != nil || GlobalConfig.Interfaces != "sw0" {
		t.Fatal("corrected policy did not survive reload", err)
	}
}

func TestRetiredReportingRevalidatesCleanRetry(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	active := GlobalConfig
	const keep = "[network]\ninterfaces='sw0'\n"
	original := keep + "[integrations." + retiredReporter + "]\napi_key='" + reportingSentinel + "'\n"
	if err := writeV4ReportingFixture(user, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	initial := intentFixtureFiles(t, root)
	blocked := errors.New("unresolved lifecycle work")
	err := RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error {
		files := intentFixtureFiles(t, root)
		if len(files) == len(initial) && files[user] == keep {
			return blocked
		}
		return nil
	})
	if !errors.Is(err, blocked) {
		t.Fatal("late preflight did not interrupt completion")
	}
	initial[user] = keep
	identity, err := os.Lstat(user)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error { return blocked }); !errors.Is(err, blocked) {
		t.Fatal("clean retry ignored unresolved lifecycle work")
	}
	checks := 0
	err = RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error {
		checks++
		if checks == 2 {
			return blocked
		}
		return nil
	})
	if !errors.Is(err, blocked) {
		t.Fatal("clean retry ignored a change during merged validation")
	}
	retry := func(path string) error {
		return RemoveRetiredReportingConfigurationWithPreflight(t.Context(), path, func() error { return nil })
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if err := RemoveRetiredReportingConfiguration(missing); err != nil {
		t.Fatal("initial setup requires no installed root", err)
	}
	invalidRoot, invalidUser := initializedUserModule(t)
	const invalid = "[core]\nssh_port='70000'\n"
	if err := writeV4ReportingFixture(invalidUser, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	for _, run := range []func(string) error{ReviewRetiredReportingConfiguration, retry} {
		if err := run(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("explicit retry accepted a vanished root")
		}
		if err := run(invalidRoot); err == nil || !strings.Contains(err.Error(), "valid merged policy") || strings.Contains(err.Error(), "70000") {
			t.Fatal("clean retry ignored or disclosed an invalid setting")
		}
		assertFileContent(t, invalidUser, invalid)
		t.Run("override", func(t *testing.T) {
			t.Setenv("SYSWARDEN_NETWORK_INTERFACES", reportingSentinel)
			if err := run(root); err == nil || strings.Contains(err.Error(), reportingSentinel) {
				t.Fatal("clean retry ignored or disclosed an override")
			}
		})
		if err := run(root); err != nil {
			t.Fatal(err)
		}
	}
	after, err := os.Lstat(user)
	if err != nil || !os.SameFile(identity, after) || !reflect.DeepEqual(initial, intentFixtureFiles(t, root)) || active != GlobalConfig {
		t.Fatal("clean retry changed files or the active snapshot")
	}
	if err := ParseConfig(root); err != nil || GlobalConfig.Interfaces != "sw0" {
		t.Fatal("clean policy did not reload", err)
	}
}

func TestRetiredReportingRechecksRestartInputs(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	for _, phase := range []string{"before exchange", "after exchange"} {
		for _, cause := range []string{"override", "canceled"} {
			t.Run(phase+"/"+cause, func(t *testing.T) {
				root, user := initializedUserModule(t)
				if err := ParseConfig(root); err != nil {
					t.Fatal(err)
				}
				current := GlobalConfig
				const keep = "[network]\ninterfaces='sw0'\n"
				original := keep + "[integrations." + retiredReporter + "]\napi_key='" + reportingSentinel + "'\n"
				if err := writeV4ReportingFixture(user, []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
				before := intentFixtureFiles(t, root)
				t.Run("interruption", func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					observed := false
					err := RemoveRetiredReportingConfigurationWithPreflight(ctx, root, func() error {
						files := intentFixtureFiles(t, root)
						if observed || len(files) <= len(before) || (files[user] == keep) != (phase == "after exchange") {
							return nil
						}
						observed = true
						if cause == "override" {
							t.Setenv("SYSWARDEN_NETWORK_INTERFACES", reportingSentinel)
						} else {
							cancel()
						}
						return nil
					})
					if !observed || err == nil || strings.Contains(err.Error(), reportingSentinel) ||
						(cause == "override" && !strings.Contains(err.Error(), "TOML-only")) ||
						(cause == "canceled" && !errors.Is(err, context.Canceled)) {
						t.Fatal("late lifecycle change was missed or disclosed")
					}
				})
				if current != GlobalConfig || !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
					t.Fatal("interruption changed the active snapshot or left an exchange stage")
				}
				if err := RemoveRetiredReportingConfiguration(root); err != nil {
					t.Fatal(err)
				}
				assertFileContent(t, user, keep)
				if err := ParseConfig(root); err != nil || GlobalConfig.Interfaces != "sw0" {
					t.Fatal("clean restart lost the selected interface", err)
				}
			})
		}
	}
}

func TestRetiredReportingWithHistoricalHADefault(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	last := GlobalConfig
	var historical map[string]string
	if err := json.Unmarshal(historicalDefaultModelsV4028, &historical); err != nil {
		t.Fatal(err)
	}
	const relative = "modules/40-integrations.toml"
	path := filepath.Join(root, relative)
	const heading = "[integrations." + retiredReporter + "]\n"
	const retired = heading + "enabled = false\napi_key = \"\"\n"
	const synthetic = heading + "enabled = true\napi_key = \"" + reportingSentinel + "\"\n"
	if strings.Count(historical[relative], retired) != 1 {
		t.Fatal("historical template unavailable")
	}
	clean := strings.Replace(historical[relative], retired, "", 1)
	original := strings.Replace(historical[relative], retired, synthetic, 1)
	if err := writeV4ReportingFixture(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	const settings = "[network]\ninterfaces='sw0'\n[integrations.webhooks]\nenabled=true\nslack_url='https://fixture.invalid/notify'\n"
	for _, extra := range []string{
		"[integrations.ha]\nenabled=true\n",
		"[integrations.ha]\ntoken='PRIVATE'\n",
		"[integrations.bunkerweb]\nenabled=true\n",
		"[integrations.bunkerweb]\nscheduler_ips=[]\n",
	} {
		if err := writeV4ReportingFixture(user, []byte(settings+extra), 0600); err != nil {
			t.Fatal(err)
		}
		before := directoryDigest(t, root)
		for _, run := range []func(string) error{ReviewRetiredReportingConfiguration, RemoveRetiredReportingConfiguration} {
			err := run(root)
			if err == nil || !strings.Contains(err.Error(), "valid merged policy") || strings.Contains(err.Error(), reportingSentinel) ||
				strings.Contains(err.Error(), "PRIVATE") || GlobalConfig != last || !reflect.DeepEqual(before, directoryDigest(t, root)) {
				t.Fatal("ambiguous HA or BunkerWeb selection was accepted, changed or disclosed")
			}
		}
	}
	if err := writeV4ReportingFixture(user, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReviewRetiredReportingConfiguration(root); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, path, original)
	for range 2 {
		if err := RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		assertFileContent(t, path, clean)
		assertFileContent(t, user, settings)
		if GlobalConfig != last {
			t.Fatal("retirement published a new runtime snapshot")
		}
	}
	if err := ParseConfigForInspection(root); err != nil || GlobalConfig.HAEnabled || GlobalConfig.BunkerWebEnabled {
		t.Fatal("historical inspection enabled unsupported protection", err)
	}
	assertFileContent(t, path, clean)
	if err := ParseConfig(root); err != nil || GlobalConfig.HAEnabled || GlobalConfig.BunkerWebEnabled ||
		!GlobalConfig.EnableWebhook || GlobalConfig.Interfaces != "sw0" {
		t.Fatal("reload changed independent choices", err)
	}
	normalized := strings.Replace(clean, "enabled = true", "enabled = false", 1) + "\n[integrations.bunkerweb]\nenabled = false\n"
	assertFileContent(t, path, normalized)
	assertFileContent(t, user, settings)
	if _, err := CaptureActivationPolicy(t.Context(), root); err != nil {
		t.Fatal("clean policy did not reopen", err)
	}
}

func TestRetiredReportingPreservesLateOriginThroughRollback(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	for _, target := range []string{"config.toml", "modules/" + userModuleName} {
		for _, after := range []bool{false, true} {
			phase := "before"
			if after {
				phase = "after"
			}
			t.Run(target+"/"+phase, func(t *testing.T) {
				root, _ := initializedUserModule(t)
				if err := ParseConfig(root); err != nil {
					t.Fatal(err)
				}
				active := GlobalConfig
				path := filepath.Join(root, target)
				keep := intentFixtureFiles(t, root)[path] + "\n"
				original := keep + "[integrations." + retiredReporter + "]\nenabled=true\napi_key='" + reportingSentinel + "'\n"
				if err := writeV4ReportingFixture(path, []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
				before := intentFixtureFiles(t, root)
				dir, err := os.OpenRoot(filepath.Dir(path))
				if err != nil {
					t.Fatal(err)
				}
				defer dir.Close()
				file, err := dir.Open(filepath.Base(path))
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				info, err := file.Stat()
				if err != nil {
					t.Fatal(err)
				}
				const witness = "private-recovery-marker"
				marked := false
				err = RemoveRetiredReportingConfigurationWithPreflight(t.Context(), root, func() error {
					files := intentFixtureFiles(t, root)
					if marked || len(files) <= len(before) || (files[path] == keep) != after {
						return nil
					}
					if err := unix.Fsetxattr(int(file.Fd()), migrationOriginAttribute, []byte(witness), unix.XATTR_CREATE); err != nil {
						return err
					}
					marked = true
					return nil
				})
				if !marked || err == nil || strings.Contains(err.Error(), reportingSentinel) || strings.Contains(err.Error(), witness) {
					t.Fatal("late creation record ignored or disclosed", err)
				}
				current, statErr := os.Lstat(path)
				buf := make([]byte, len(witness))
				n, readErr := unix.Fgetxattr(int(file.Fd()), migrationOriginAttribute, buf)
				if statErr != nil || !os.SameFile(info, current) || readErr != nil || n != len(buf) || string(buf) != witness ||
					!reflect.DeepEqual(before, intentFixtureFiles(t, root)) || GlobalConfig != active {
					t.Fatal("failed exchange lost the original file, its marker or the current policy")
				}
				if err := ReviewRetiredReportingConfiguration(root); err == nil {
					t.Fatal("retry accepted a protected original")
				}
			})
		}
	}
}
