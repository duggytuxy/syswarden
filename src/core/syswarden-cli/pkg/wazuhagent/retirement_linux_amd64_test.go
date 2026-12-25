//go:build linux && amd64

package wazuhagent

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"syswarden-cli/config"
)

// Model a private restore using the pinned integration module and its
// supported cleaned variant. Never run a package manager or a live migration.
func TestRetiredReportingRestoreStopsWazuhApproval(t *testing.T) {
	const module = "modules/40-integrations.toml"
	const user = "modules/99-user.toml"
	const independent = "[integrations.wazuh]\nenabled=true\nip='192.0.2.20'\n"
	const marker = "synthetic-retirement-marker"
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
	write(user, independent)
	old := variants[module][3] // Pinned v4.10.4 default.
	const settings = "api_key = ''\nenabled = false\n"
	restored := strings.Replace(old, settings, "api_key = '"+marker+"'\nenabled = true\n", 1)
	_, tail, found := strings.Cut(old, settings)
	clean := "[integrations]\n" + tail
	if !found || !slices.Contains(variants[module], clean) {
		t.Fatal("missing historical integration model or its cleaned variant")
	}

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

	write(user, independent+"install_agent=true\nagent_version='5.0.0'\n")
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
	f := newFirstInstall(t, "deb")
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
