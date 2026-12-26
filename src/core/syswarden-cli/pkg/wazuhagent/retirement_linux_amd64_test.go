//go:build linux && amd64

package wazuhagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"syswarden-cli/config"
)

const (
	retirementModule      = "modules/40-integrations.toml"
	retirementUser        = "modules/99-user.toml"
	retirementIndependent = "[integrations.wazuh]\nenabled=true\nip='192.0.2.20'\n"
	retirementInstall     = retirementIndependent + "install_agent=true\nagent_version='5.0.0'\n"
	retirementMarker      = "synthetic-retirement-marker"
)

// Model a private restore using the pinned integration module and its
// supported cleaned variant. Never run a package manager or a live migration.
func retirementFixture(t *testing.T) (string, func(string, string), string, string) {
	t.Helper()
	root := t.TempDir()
	files := fixtureRoot(t, root)
	if err := files.Mkdir("modules", 0700); err != nil {
		t.Fatal(err)
	}
	variants, err := config.DefaultModularFileVariants(root)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		t.Helper()
		if err := files.WriteFile("next", []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := files.Rename("next", name); err != nil {
			t.Fatal(err)
		}
	}
	for path, models := range variants {
		write(path, models[1]) // Standard list policy.
	}
	write(retirementUser, retirementIndependent)
	old := variants[retirementModule][3] // Pinned v4.10.4 default.
	const settings = "api_key = ''\nenabled = false\n"
	restored := strings.Replace(old, settings, "api_key = '"+retirementMarker+"'\nenabled = true\n", 1)
	_, tail, found := strings.Cut(old, settings)
	clean := "[integrations]\n" + tail
	if !found || !slices.Contains(variants[retirementModule], clean) {
		t.Fatal("missing historical integration model or its cleaned variant")
	}
	return root, write, restored, clean
}

func TestRetiredReportingRestoreStopsWazuhApproval(t *testing.T) {
	const marker = retirementMarker
	const module = retirementModule
	root, write, restored, clean := retirementFixture(t)
	files := fixtureRoot(t, root)
	ctx := t.Context()
	reject := func() {
		t.Helper()
		policy, err := config.CaptureActivationPolicy(ctx, root)
		if policy != nil || err == nil || strings.Contains(err.Error(), marker) {
			t.Fatal("historical settings entered approval or diagnostics")
		}
		preview, err := config.PreviewConfiguration(ctx, root)
		if err == nil || strings.Contains(err.Error(), marker) || len(preview.Effects)+len(preview.ModulePlan) != 0 {
			t.Fatal("historical settings entered the package preview")
		}
	}
	write(module, restored)
	reject()
	write(module, clean)
	for range 2 {
		policy, err := config.CaptureActivationPolicy(ctx, root)
		if err != nil {
			t.Fatal("clean policy refused")
		}
		effective, err := policy.Configuration(ctx)
		if err != nil || !effective.EnableWazuh || effective.WazuhInstallAgent || effective.WazuhAgentVersion != "" ||
			effective.ListChoice != "1" || effective.FirewallPolicyMode != "lists" {
			t.Fatal("fresh capture lost independent choices or inferred installation consent")
		}
		raw, err := json.Marshal(policy.Review())
		if err != nil || bytes.Contains(raw, []byte(marker)) || bytes.Contains(raw, []byte("192.0.2.20")) {
			t.Fatal("private integration values escaped into review")
		}
	}

	write(retirementUser, retirementInstall)
	policy, err := config.CaptureActivationPolicy(ctx, root)
	if err != nil {
		t.Fatal("explicit request refused")
	}
	effective, err := policy.Configuration(ctx)
	if err != nil || !effective.WazuhInstallAgent || effective.WazuhAgentVersion != config.ApprovedWazuhAgentVersion {
		t.Fatal("clean policy did not retain the explicit package request")
	}
	// Keep the reviewed inode open so the temporary filesystem cannot
	// recycle it when the same clean bytes return under a new name.
	held, err := files.Open(module)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	f := newFirstInstallWithPolicy(t, "deb", policy.Review().Digest)
	f.engine.guard = policy.Revalidate
	f.preflight = func() error { write(module, restored); return nil }
	text, err := f.attempt(ctx, f.token)
	if err == nil || !slices.Equal(f.calls, []string{"check"}) || strings.Contains(text+err.Error(), marker) {
		t.Fatal("restored configuration allowed dispatch or exposed the credential")
	}
	f.assertFiles()
	reject()
	write(module, clean)
	if policy.Revalidate(ctx) == nil {
		t.Fatal("returning to cleaned bytes revived an earlier approval")
	}
}

func TestRetiredReportingRestorePreventsWazuhConfirmation(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, when := range []string{"dispatch", "service"} {
			t.Run(family+"/"+when, func(t *testing.T) {
				ctx := t.Context()
				root, write, restored, clean := retirementFixture(t)
				write(retirementModule, clean)
				write(retirementUser, retirementInstall)
				policy, err := config.CaptureActivationPolicy(ctx, root)
				if err != nil {
					t.Fatal("clean policy refused")
				}
				f := newFirstInstallWithPolicy(t, family, policy.Review().Digest)
				f.engine.guard = policy.Revalidate
				want := []string{intentName}
				if when == "dispatch" {
					f.apply = func() error {
						f.host.Version, f.host.ConfigPresent = nativeVersion, true
						write(retirementModule, restored)
						return nil
					}
				} else {
					want = append(want, outcomeName)
					f.engine.service = func(context.Context) string {
						write(retirementModule, restored)
						return "active/running"
					}
				}
				output, err := f.attempt(ctx, f.token)
				if !errors.Is(err, errPending) || strings.Contains(output, " installed.") ||
					strings.Contains(output, "active/running") || strings.Contains(output+err.Error(), retirementMarker) {
					t.Fatal("restore did not suppress confirmation or disclosed private values")
				}
				f.assertFiles(want...)
				stage := fixtureRoot(t, f.dir)
				for _, name := range want {
					raw, err := stage.ReadFile(name)
					if err != nil || bytes.Contains(raw, []byte(retirementMarker)) || bytes.Contains(raw, []byte("192.0.2.20")) {
						t.Fatal("private integration values escaped into recovery evidence")
					}
				}
				if got, err := config.CaptureActivationPolicy(ctx, root); got != nil || err == nil || strings.Contains(err.Error(), retirementMarker) {
					t.Fatal("fresh capture admitted or exposed restored settings")
				}
				write(retirementModule, clean)
				write(retirementUser, retirementIndependent)
				restarted, err := config.CaptureActivationPolicy(ctx, root)
				if err != nil {
					t.Fatal("clean independent policy refused")
				}
				effective, err := restarted.Configuration(ctx)
				if err != nil || effective.WazuhInstallAgent || !effective.EnableWazuh || effective.WazuhAgentVersion != "" ||
					effective.FirewallPolicyMode != "lists" || effective.ListChoice != "1" {
					t.Fatal("clean configuration reload changed independent choices")
				}
				// A later explicit request with a different manager still
				// cannot adopt records bound to the earlier policy.
				write(retirementUser, strings.Replace(retirementInstall, "192.0.2.20", "192.0.2.21", 1))
				reviewed, err := config.CaptureActivationPolicy(ctx, root)
				if err != nil {
					t.Fatal("new explicit policy refused")
				}
				f.engine.guard = reviewed.Revalidate
				f.scope.Policy = reviewed.Review().Digest
				if text, err := f.attempt(ctx, ""); !errors.Is(err, errPending) || text != "" || !slices.Equal(f.calls, []string{"check", "apply"}) {
					t.Fatal("a different policy adopted or replayed recovery evidence")
				}
				f.assertFiles(want...)
			})
		}
	}
}

// Simulate the guard after the coordinator has approved a pending request.
// The service query and inactive-state witness are synthetic. Configuration
// recapture and journal custody use real files in private temporary trees.
func TestRetiredReportingRestoreAfterWazuhAuthorization(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, when := range []string{"service", "absence", "activation", "withdrawn"} {
			t.Run(family+"/"+when, func(t *testing.T) {
				ctx := t.Context()
				root, write, restored, clean := retirementFixture(t)
				write(retirementModule, clean)
				write(retirementUser, retirementInstall)
				policy, err := config.CaptureActivationPolicy(ctx, root)
				if err != nil {
					t.Fatal("clean policy refused")
				}
				host, err := policy.HostSHA256()
				if err != nil {
					t.Fatal("missing host binding")
				}
				scope := Scope{Policy: policy.Review().Digest, Host: host, Absence: strings.Repeat("c", 64)}
				f := newFirstInstallWithScope(t, family, scope)
				f.engine.guard = policy.Revalidate
				witness := func(context.Context, *config.ActivationPolicy) (string, error) { return scope.Absence, nil }
				if !dispatchPolicyCurrent(ctx, root, scope, witness) {
					t.Fatal("clean handoff refused")
				}
				unitRoot := t.TempDir()
				run := f.engine.run
				reached := false
				f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
					if check {
						return run(ctx, plan, file, check, confirm)
					}
					if err := confirm(); err != nil {
						t.Fatal("clean parent confirmation failed")
					}
					probe := managerFixture(t, func() string {
						if when == "service" {
							write(retirementModule, restored)
						}
						if when == "withdrawn" {
							write(retirementUser, retirementIndependent)
						}
						return managerReady
					})
					if err := probe.checkAgentServices(ctx, unitRoot, os.Geteuid()); err != nil {
						t.Fatal("simulated service check failed", err)
					}
					reached = true
					permitted := dispatchPolicyCurrent(ctx, root, plan.Scope, func(ctx context.Context, p *config.ActivationPolicy) (string, error) {
						switch when {
						case "absence":
							write(retirementModule, restored)
						case "activation":
							return strings.Repeat("d", 64), nil
						default:
							t.Fatal("changed policy reached the inactive-state check")
						}
						return witness(ctx, p)
					})
					if permitted {
						t.Fatal("stale authorization permitted native execution")
					}
					return errGuard
				}
				output, err := f.attempt(ctx, f.token)
				if !reached || !errors.Is(err, errGuard) || !errors.Is(err, errPending) || strings.Contains(output+err.Error(), retirementMarker) ||
					strings.Contains(output, " installed.") || !slices.Equal(f.calls, []string{"check"}) {
					t.Fatal("last handoff leaked restored settings or lost pending state")
				}
				f.assertFiles(intentName)
				if when == "service" || when == "absence" {
					raw, err := fixtureRoot(t, root).ReadFile(retirementModule)
					if err != nil || string(raw) != restored {
						t.Fatal("guard overwrote the restored source")
					}
					write(retirementModule, clean)
				}
				if when != "withdrawn" {
					write(retirementUser, retirementIndependent)
				}
				reopened, err := config.CaptureActivationPolicy(ctx, root)
				if err != nil {
					t.Fatal("clean configuration could not reopen")
				}
				c, err := reopened.Configuration(ctx)
				if err != nil || !c.EnableWazuh || c.WazuhInstallAgent || c.WazuhAgentVersion != "" || c.ListChoice != "1" || c.FirewallPolicyMode != "lists" {
					t.Fatal("independent selection or list policy changed")
				}
				write(retirementUser, retirementInstall)
				next, err := config.CaptureActivationPolicy(ctx, root)
				if err != nil {
					t.Fatal("fresh request unavailable")
				}
				f.engine.guard = next.Revalidate
				f.scope.Policy = next.Review().Digest
				if _, err := f.attempt(ctx, ""); !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
					t.Fatal("reopened request allowed replay")
				}
				f.assertFiles(intentName)
			})
		}
	}
}

// An interrupted exchange can leave the old document outside the active
// TOML inventory. Preserve the private stage, including its exact bytes.
func TestRetirementStageStopsPackageApproval(t *testing.T) {
	for _, path := range []string{".config.toml.tmp-", "modules/.40-integrations.toml.tmp-"} {
		t.Run(path, func(t *testing.T) {
			ctx := t.Context()
			root, write, restored, clean := retirementFixture(t)
			files := fixtureRoot(t, root)
			write(retirementModule, clean)
			write(retirementUser, retirementInstall)
			stage := path + strings.Repeat("c", 32)
			policy, err := config.CaptureActivationPolicy(ctx, root)
			if err != nil {
				t.Fatal("clean policy refused", err)
			}
			f := newFirstInstallWithPolicy(t, "deb", policy.Review().Digest)
			f.engine.guard = policy.Revalidate
			f.preflight = func() error { write(stage, restored); return nil }
			output, err := f.attempt(ctx, f.token)
			if err == nil || !strings.Contains(err.Error(), "pending configuration stage") ||
				strings.Contains(output+err.Error(), retirementMarker) || !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("interrupted exchange allowed dispatch or exposed the original")
			}
			f.assertFiles()
			if preview, err := config.PreviewConfiguration(ctx, root); err == nil || len(preview.Effects)+len(preview.ModulePlan) != 0 ||
				strings.Contains(err.Error(), retirementMarker) {
				t.Fatal("preview exposed an unresolved exchange")
			}
			if fresh, err := config.CaptureActivationPolicy(ctx, root); err == nil || fresh != nil || strings.Contains(err.Error(), retirementMarker) {
				t.Fatal("restart accepted an unresolved exchange")
			}
			for name, want := range map[string]string{stage: restored, retirementUser: retirementInstall, retirementModule: clean} {
				if raw, err := files.ReadFile(name); err != nil || string(raw) != want {
					t.Fatal("refusal changed private or active configuration")
				}
			}
			// Simulate independent review and retention outside the active
			// configuration. A separate backup is not an unfinished exchange.
			if err := files.Rename(stage, "private-backup"); err != nil {
				t.Fatal(err)
			}
			write(retirementUser, retirementIndependent)
			fresh, err := config.CaptureActivationPolicy(ctx, root)
			if err != nil {
				t.Fatal("reviewed configuration refused")
			}
			c, err := fresh.Configuration(ctx)
			if err != nil || !c.EnableWazuh || c.WazuhInstallAgent || c.WazuhAgentVersion != "" ||
				c.ListChoice != "1" || c.FirewallPolicyMode != "lists" {
				t.Fatal("independent choices changed after recovery")
			}
			if raw, err := files.ReadFile("private-backup"); err != nil || string(raw) != restored {
				t.Fatal("recovery altered private evidence")
			}
		})
	}
}
