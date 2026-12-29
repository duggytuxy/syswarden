package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func TestConfigEditorExposesBunkerWebIntegrationModule_SW_CFG_002(t *testing.T) {
	if target := configEditorTarget(5); target != "40-integrations.toml" {
		t.Fatalf("integration editor target = %q, want 40-integrations.toml", target)
	}
}

func TestConfigEditorLaunchesOperatorExecutableWithOnePrivatePath(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const script = `#!/bin/sh
[ "$#" -eq 1 ] || exit 2
IFS= read -r value || exit 3
printf '%s' "$value" > "$1" || exit 4
printf '%s' "$1"
printf 'edited' >&2
`
	if err := root.WriteFile("custom editor", []byte(script), 0700); err != nil { // #nosec G306 -- [0700] Execute the custom editor through its alias with owner-only access.
		t.Fatal(err)
	}
	if err := root.Symlink("custom editor", "vi"); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", dir)
	const target = "-private copy; literal.toml"
	for _, editor := range []string{"vi", filepath.Join(dir, "custom editor")} {
		var stdout, stderr bytes.Buffer
		if err := launchConfigEditor(editor, target, strings.NewReader("updated\n"), &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		content, err := root.ReadFile(target)
		if err != nil || string(content) != "updated" || stdout.String() != filepath.Join(dir, target) || stderr.String() != "edited" {
			t.Fatalf("editor argument or streams changed: %q, %q, %q, %v", content, stdout.String(), stderr.String(), err)
		}
	}
}

func TestConfigEditorRejectsRelativeAndUnsafeExecutables(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("editor", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil { // #nosec G306 -- [0700] Ensure the editor is executable before testing relative lookup and unsafe modes.
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", ".")
	for _, setting := range []string{"execerrdot=1", "execerrdot=0"} {
		t.Setenv("GODEBUG", setting)
		for _, editor := range []string{"editor", "./editor"} {
			if err := launchConfigEditor(editor, "config.toml", nil, nil, nil); !errors.Is(err, exec.ErrDot) {
				t.Fatalf("relative editor with %s returned %v", setting, err)
			}
		}
	}
	t.Setenv("PATH", dir)
	for _, editor := range []string{dir, "editor --flag", "missing"} {
		if err := launchConfigEditor(editor, "config.toml", nil, nil, nil); err == nil {
			t.Fatal("invalid editor selection accepted")
		}
	}
	for _, mode := range []os.FileMode{0600, 0720, 0702, os.ModeSticky | 0700} {
		if err := root.Chmod("editor", mode); err != nil {
			t.Fatal(err)
		}
		if err := launchConfigEditor("editor", "config.toml", nil, nil, nil); err == nil {
			t.Fatalf("accepted unsafe editor mode %v", mode)
		}
	}
}

func TestConfigCommandReturnsErrorWhenModulesAreUnavailable_SW_CFG_001(t *testing.T) {
	previousRoot := configEditorRoot
	configEditorRoot = filepath.Join(t.TempDir(), "missing-config")
	t.Cleanup(func() { configEditorRoot = previousRoot })
	var output bytes.Buffer
	configCmd.SetIn(strings.NewReader("0\n"))
	configCmd.SetOut(&output)
	if err := configCmd.RunE(configCmd, nil); err == nil {
		t.Fatal("config command reported success without a modules directory")
	}
	if strings.Contains(output.String(), "updated successfully") {
		t.Fatalf("missing modules emitted false success: %s", output.String())
	}
}

func TestConfigCommandPropagatesEditorFailureAndUsesPrivateIntegrationCopy_SW_CFG_001(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(filepath.Join(root, "modules"), 0750); err != nil {
		t.Fatal(err)
	}
	previousContext := configCmd.Context()
	configCmd.SetContext(context.Background())
	t.Cleanup(func() { configCmd.SetContext(previousContext) })
	previousRoot := configEditorRoot
	previousLauncher := launchConfigEditor
	previousEditor, editorWasSet := os.LookupEnv("EDITOR")
	configEditorRoot = root
	if err := os.Setenv("EDITOR", "/test/failing-editor"); err != nil {
		t.Fatal(err)
	}
	var openedPath string
	launchConfigEditor = func(editor, targetPath string, stdin io.Reader, stdout, stderr io.Writer) error {
		openedPath = targetPath
		return errors.New("injected editor failure")
	}
	t.Cleanup(func() {
		configEditorRoot = previousRoot
		launchConfigEditor = previousLauncher
		if editorWasSet {
			_ = os.Setenv("EDITOR", previousEditor)
		} else {
			_ = os.Unsetenv("EDITOR")
		}
	})
	var output bytes.Buffer
	configCmd.SetIn(strings.NewReader("5\n"))
	configCmd.SetOut(&output)
	configCmd.SetErr(&output)
	err := configCmd.RunE(configCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "injected editor failure") {
		t.Fatalf("config editor error = %v", err)
	}
	want := filepath.Join(root, "modules", "40-integrations.toml")
	if openedPath == want || filepath.Base(openedPath) != "40-integrations.toml" {
		t.Fatalf("integration editor must use a private copy, got %q", openedPath)
	}
	if _, err := os.Lstat(filepath.Dir(openedPath)); !os.IsNotExist(err) {
		t.Fatal("failed editor left a working directory")
	}
	if strings.Contains(output.String(), "updated successfully") {
		t.Fatalf("failed editor emitted false success: %s", output.String())
	}
}

func TestConfigValidateCommandReportsCurrentSchema_SW_CFG_002(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config")
	if err := config.InitializeDefaults(root); err != nil {
		t.Fatal(err)
	}
	flag := configValidateCmd.Flags().Lookup("path")
	previous := flag.Value.String()
	if err := configValidateCmd.Flags().Set("path", root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = configValidateCmd.Flags().Set("path", previous) })
	var output bytes.Buffer
	configValidateCmd.SetOut(&output)
	if err := configValidateCmd.RunE(configValidateCmd, nil); err != nil {
		t.Fatalf("config validate error = %v", err)
	}
	if !strings.Contains(output.String(), "Configuration is valid (schema: 2).") {
		t.Fatalf("config validate output = %q", output.String())
	}
}

func TestConfigMigrateDryRunAliasHasNoFilesystemSideEffects_SW_CFG_002(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "legacy.conf")
	destination := filepath.Join(root, "config")
	if err := os.WriteFile(source, []byte(config.DefaultConfig), 0600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"source": source, "output": destination, "dry-run": "true"} {
		flag := configMigrateCmd.Flags().Lookup(name)
		previous := flag.Value.String()
		if err := configMigrateCmd.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = configMigrateCmd.Flags().Set(name, previous) })
	}
	var output bytes.Buffer
	configMigrateCmd.SetOut(&output)
	if err := configMigrateCmd.RunE(configMigrateCmd, nil); err != nil {
		t.Fatalf("config migrate --dry-run error = %v", err)
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		t.Fatalf("config migrate --dry-run created destination state: %v", err)
	}
	if _, _, err := rootCmd.Find([]string{"migrate-config"}); err != nil {
		t.Fatalf("legacy migrate-config alias is unavailable: %v", err)
	}
}

func TestConfigGetUsesValidatedDescriptorRootedLoader_SW_CFG_002(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config")
	if err := config.InitializeDefaults(root); err != nil {
		t.Fatal(err)
	}
	previousRoot := configGetRoot
	configGetRoot = root
	t.Cleanup(func() { configGetRoot = previousRoot })
	var output bytes.Buffer
	configGetCmd.SetOut(&output)
	if err := configGetCmd.RunE(configGetCmd, []string{"core.firewall_backend"}); err != nil {
		t.Fatalf("config-get error = %v", err)
	}
	if strings.TrimSpace(output.String()) != "keep" {
		t.Fatalf("config-get output = %q", output.String())
	}
	networkPath := filepath.Join(root, "modules", "10-network.toml")
	networkContent, err := os.ReadFile(networkPath) // #nosec G304 G703 -- networkPath is a fixed filename beneath t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	networkContent = []byte(strings.Replace(string(networkContent), "blocked_countries = []", `blocked_countries = ["kp", "us"]`, 1))
	if err := os.WriteFile(networkPath, networkContent, 0600); err != nil { // #nosec G703 -- networkPath is a fixed filename beneath t.TempDir
		t.Fatal(err)
	}
	output.Reset()
	if err := configGetCmd.RunE(configGetCmd, []string{"network.geo.blocked_countries"}); err != nil {
		t.Fatalf("config-get array error = %v", err)
	}
	if strings.TrimSpace(output.String()) != `["kp","us"]` {
		t.Fatalf("config-get array output = %q", output.String())
	}
	if err := configGetCmd.RunE(configGetCmd, []string{"missing.value"}); err == nil {
		t.Fatal("config-get reported success for a missing key")
	}
}

func TestConfigValidateAndGetHonorUserArrayPriority_SW_CFG_002(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config")
	if err := config.InitializeDefaults(root); err != nil {
		t.Fatal(err)
	}
	networkPath := filepath.Join(root, "modules", "10-network.toml")
	networkContent, err := os.ReadFile(networkPath) // #nosec G304 G703 -- networkPath is a fixed filename beneath t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	networkContent = []byte(strings.Replace(string(networkContent), "blocked_countries = []", `blocked_countries = ["be"]`, 1))
	networkContent = []byte(strings.Replace(string(networkContent), "blocked_asns = []", `blocked_asns = ["AS64500"]`, 1))
	if err := os.WriteFile(networkPath, networkContent, 0600); err != nil { // #nosec G703 -- networkPath is a fixed filename beneath t.TempDir
		t.Fatal(err)
	}

	previousRoot := configGetRoot
	configGetRoot = root
	t.Cleanup(func() { configGetRoot = previousRoot })
	pathFlag := configValidateCmd.Flags().Lookup("path")
	previousPath := pathFlag.Value.String()
	if err := configValidateCmd.Flags().Set("path", root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = configValidateCmd.Flags().Set("path", previousPath) })

	validate := func() {
		t.Helper()
		var output bytes.Buffer
		configValidateCmd.SetOut(&output)
		if err := configValidateCmd.RunE(configValidateCmd, nil); err != nil {
			t.Fatalf("config validate error = %v", err)
		}
		if !strings.Contains(output.String(), "Configuration is valid") {
			t.Fatalf("config validate output = %q", output.String())
		}
	}
	get := func(key string) string {
		t.Helper()
		var output bytes.Buffer
		configGetCmd.SetOut(&output)
		if err := configGetCmd.RunE(configGetCmd, []string{key}); err != nil {
			t.Fatalf("config-get %s error = %v", key, err)
		}
		return strings.TrimSpace(output.String())
	}

	userPath := filepath.Join(root, "modules", "99-user.toml")
	for _, test := range []struct {
		name    string
		content string
		wantGeo string
		wantASN string
	}{
		{
			name: "non-empty override",
			content: `[network.geo]
blocked_countries = ["jp", "kp"]

[network.asn]
blocked_asns = ["AS15169", "AS13335"]
`,
			wantGeo: `["jp","kp"]`,
			wantASN: `["AS15169","AS13335"]`,
		},
		{
			name: "empty override",
			content: `[network.geo]
blocked_countries = []

[network.asn]
blocked_asns = []
`,
			wantGeo: `[]`,
			wantASN: `[]`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(userPath, []byte(test.content), 0600); err != nil {
				t.Fatal(err)
			}
			validate()
			if got := get("network.geo.blocked_countries"); got != test.wantGeo {
				t.Fatalf("config-get GEO = %q, want %q", got, test.wantGeo)
			}
			if got := get("network.asn.blocked_asns"); got != test.wantASN {
				t.Fatalf("config-get ASN = %q, want %q", got, test.wantASN)
			}
		})
	}
}
