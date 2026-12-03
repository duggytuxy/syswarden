//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

func isolatedSSHVMNativePackage(t *testing.T) (string, string) {
	t.Helper()
	name, mode := os.Getenv("SYSWARDEN_SSH_VM_NATIVE_PACKAGE"), os.Getenv("SYSWARDEN_SSH_VM_NATIVE_ERASE")
	if name == "" && mode == "" {
		return "", ""
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	if name != "syswarden" && name != "syswarden-base" && name != "standalone" {
		t.Fatal("unsupported private package identity")
	}
	switch mode {
	case "dpkg-remove", "dpkg-purge", "apt-remove", "apt-purge", "dpkg-remove-later-purge", "apt-remove-later-purge", "uninstall":
	default:
		t.Fatal("unsupported private erase entrypoint")
	}
	if (name == "standalone") != (mode == "uninstall") {
		t.Fatal("standalone and native removal modes must stay separate")
	}
	return name, mode
}

func isolatedSSHVMNativeCommand(t *testing.T, ctx context.Context, purpose, executable string, args ...string) ([]byte, error) {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	switch executable {
	case "/usr/bin/dpkg-query", "/usr/bin/dpkg", "/usr/bin/apt-get", "/oracle/syswarden-cli", "/opt/syswarden/bin/syswarden-cli", "/usr/bin/systemctl", "/usr/sbin/nft", "/usr/bin/apt-mark":
	default:
		t.Fatal("native fixture executable is outside its closed allowlist")
	}
	if purpose == "" || filepath.Base(purpose) != purpose || strings.ContainsAny(purpose, "\\\x00") {
		t.Fatal("invalid private fixture record name")
	}
	command := exec.CommandContext(ctx, executable, args...) // #nosec G204 -- Closed executable allowlist and fixed callers in the DMI/kernel/namespace-guarded network-free VM; no shell or production host path.
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "GOMAXPROCS=2"}
	output := &parserOutput{}
	command.Stdout = output
	command.Stderr = output
	runErr := command.Run()
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(output.Bytes())
	if err := errors.Join(root.WriteFile(purpose, wire, 0600), root.Close()); err != nil {
		t.Fatal(err)
	}
	return wire, runErr
}

func isolatedSSHVMVerifyInstalledCandidate(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	if name == "standalone" {
		isolatedSSHVMRequireStandaloneRegistrationAbsent(t, ctx, "absent-registration")
	} else {
		isolatedSSHVMRequireInstalledRegistration(t, ctx, "installed-package", name, nil)
	}
	installed, err := os.ReadFile("/opt/syswarden/bin/syswarden-cli")
	if err != nil {
		t.Fatal(err)
	}
	oraclePath := "/oracle/syswarden-cli"
	if os.Getenv("SYSWARDEN_SSH_VM_NATIVE_EXPECTED_VERSION") == "5.00.0" {
		oraclePath = "/oracle/syswarden-cli-source"
	}
	oracle, err := os.ReadFile(oraclePath)
	if err != nil || !bytes.Equal(installed, oracle) {
		t.Fatal("installed candidate CLI differs from captured fixture binary", err)
	}
	for _, unit := range []string{"syswarden-core.service", "syswarden-firewall.service"} {
		if _, err := isolatedSSHVMNativeCommand(t, ctx, "fresh-inactive-"+strings.TrimSuffix(unit, ".service"), "/usr/bin/systemctl", "is-active", "--quiet", unit); err == nil {
			t.Fatal("fresh package activated a product service", unit)
		}
	}
	summary, err := InspectRemovalEvidence(ctx)
	if err != nil || !summary.EvidenceRetired || len(summary.BackupPaths) != 0 || len(summary.OperatorPaths) != 0 {
		t.Fatal("fresh package created SSH authority", summary, err)
	}
}

func isolatedSSHVMAdminSnapshot(t *testing.T, ctx context.Context, label string) map[string]string {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	fixtureRoot, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := fixtureRoot.Close(); err != nil {
			t.Error(err)
		}
	}()
	result := map[string]string{}
	for _, name := range []string{MainPath, "/etc/syswarden/config/modules/05-ssh.toml", "/etc/ssh/oracle_authorized_keys", "/etc/ssh/ssh_host_ed25519_key", "/etc/cron.d/administrator", "/etc/systemd/system/administrator-firewall.service", "/etc/nftables.administrator.conf", "/etc/sysctl.d/99-administrator.conf"} {
		wire, err := fixtureRoot.ReadFile(strings.TrimPrefix(name, "/"))
		if err != nil {
			t.Fatal("administrator fixture is incomplete", name, err)
		}
		result[name] = digestBytes(wire)
		info, err := fixtureRoot.Stat(strings.TrimPrefix(name, "/"))
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("missing Linux fixture metadata")
		}
		result[name+".metadata"] = fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Mode, stat.Uid, stat.Gid, stat.Nlink, stat.Size, stat.Mtim.Sec, stat.Mtim.Nsec, stat.Ctim.Sec, stat.Ctim.Nsec)
	}
	for _, name := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		wire, err := fixtureRoot.ReadFile(strings.TrimPrefix(name, "/"))
		if err != nil {
			t.Fatal(err)
		}
		result[name] = string(wire)
	}
	nft, err := isolatedSSHVMNativeCommand(t, ctx, label+"-administrator-nft", "/usr/sbin/nft", "-s", "list", "table", "inet", "administrator")
	if err != nil {
		t.Fatal(err, string(nft))
	}
	result["administrator-nft"] = digestBytes(nft)
	for _, unit := range []string{"ssh.service", "cron.service", "administrator-firewall.service"} {
		wire, err := isolatedSSHVMNativeCommand(t, ctx, label+"-"+strings.TrimSuffix(unit, ".service"), "/usr/bin/systemctl", "is-active", unit)
		if err != nil || string(wire) != "active\n" {
			t.Fatal("unrelated service lost", unit, err, string(wire))
		}
		result[unit] = "active"
	}

	packages, err := isolatedSSHVMNativeCommand(t, ctx, label+"-packages", "/usr/bin/dpkg-query", "-W", "-f=${Package}|${Status}|${Version}|${Architecture}\n")
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, line := range strings.Split(string(packages), "\n") {
		if line != "" && !strings.HasPrefix(line, "syswarden|") && !strings.HasPrefix(line, "syswarden-base|") {
			lines = append(lines, line)
		}
	}
	sort.Strings(lines)
	result["unrelated-packages"] = digestBytes([]byte(strings.Join(lines, "\n")))
	for _, reason := range []string{"showmanual", "showauto"} {
		wire, err := isolatedSSHVMNativeCommand(t, ctx, label+"-"+reason, "/usr/bin/apt-mark", reason)
		if err != nil {
			t.Fatal(err)
		}
		lines = nil
		for _, line := range strings.Split(string(wire), "\n") {
			if line != "" && line != "syswarden" && line != "syswarden-base" {
				lines = append(lines, line)
			}
		}
		sort.Strings(lines)
		result[reason] = digestBytes([]byte(strings.Join(lines, "\n")))
	}
	return result
}

func isolatedSSHVMRetainOperatorConfiguration(t *testing.T, ctx context.Context) {
	t.Helper()
	executable := "/oracle/syswarden-cli"
	if name, _ := isolatedSSHVMNativePackage(t); name == "standalone" {
		executable = "/opt/syswarden/bin/syswarden-cli"
	}
	wire, err := isolatedSSHVMNativeCommand(t, ctx, "retention-review", executable, "recover-removal", "--retain-operator-config")
	if err != nil {
		t.Fatal("operator retention review refused", err, string(wire))
	}
	var plan struct {
		Files []struct {
			Path string `json:"path"`
		} `json:"files"`
	}
	start := bytes.IndexByte(wire, '{')
	if start < 0 {
		t.Fatal("retention plan missing")
	}
	if err := json.NewDecoder(bytes.NewReader(wire[start:])).Decode(&plan); err != nil || len(plan.Files) == 0 {
		t.Fatal("invalid retention review", err)
	}
	for _, file := range plan.Files {
		if file.Path != "/etc/syswarden/config/config.toml" && file.Path != "/etc/syswarden/config/modules/05-ssh.toml" && file.Path != "/etc/syswarden/config/modules/99-user.toml" {
			t.Fatal("unexpected administrator retention path", file.Path)
		}
	}
	digest := ""
	for _, line := range strings.Split(string(wire), "\n") {
		if strings.HasPrefix(line, "Plan SHA-256: ") {
			if digest != "" {
				t.Fatal("duplicate retention digest")
			}
			digest = strings.TrimPrefix(line, "Plan SHA-256: ")
		}
	}
	if !lowerDigest.MatchString(digest) {
		t.Fatal("invalid retention digest")
	}
	output, err := isolatedSSHVMNativeCommand(t, ctx, "retention-apply", executable, "recover-removal", "--retain-operator-config", "--apply", "--plan-sha256", digest)
	if err != nil {
		t.Fatal("reviewed operator retention refused", err, string(output))
	}
}

func isolatedSSHVMRefuseActiveNativeRemoval(t *testing.T, ctx context.Context) {
	t.Helper()
	name, mode := isolatedSSHVMNativePackage(t)
	var registration []byte
	if name != "standalone" {
		registration = isolatedSSHVMRequireInstalledRegistration(t, ctx, "before-active-refusal-product-registration", name, nil)
	}
	before := isolatedSSHVMAdminSnapshot(t, ctx, "before-active-refusal")
	image := isolatedSSHMainImage(t)
	accepted, err := os.ReadFile(sshJournalDirectory + "/" + sshActivationAcceptedName)
	if err != nil {
		t.Fatal(err)
	}
	executable, args := isolatedSSHVMEraseInvocation(name, mode)
	output, err := isolatedSSHVMNativeCommand(t, ctx, "native-active-erase-refusal", executable, args...)
	if err == nil || !bytes.Contains(output, []byte("SSH removal readiness requires completed independent restoration")) {
		t.Fatal("actual native erase missed active SSH refusal", err, string(output))
	}
	if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, ctx, "after-active-refusal")) || !reflect.DeepEqual(image, isolatedSSHMainImage(t)) {
		t.Fatal("actual native refusal changed unrelated state or active SSH")
	}
	if name != "standalone" {
		isolatedSSHVMRequireInstalledRegistration(t, ctx, "after-active-refusal-product-registration", name, registration)
	}
	current, err := os.ReadFile(sshJournalDirectory + "/" + sshActivationAcceptedName)
	if err != nil || !bytes.Equal(current, accepted) {
		t.Fatal("actual native refusal changed accepted SSH evidence", err)
	}
	if _, err := os.Lstat("/var/lib/syswarden/removal-in-progress-v1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("actual native refusal published removal barrier", err)
	}
	t.Log("actual native erase refused active managed SSH before barrier and effects", name, mode)
}

func isolatedSSHVMRequireInstalledRegistration(t *testing.T, ctx context.Context, label, name string, before []byte) []byte {
	t.Helper()
	if name != "syswarden" && name != "syswarden-base" {
		t.Fatal("native registration oracle requires the selected package identity")
	}
	version := "5.00.1"
	if requested := os.Getenv("SYSWARDEN_SSH_VM_NATIVE_EXPECTED_VERSION"); requested != "" {
		if os.Getenv("SYSWARDEN_SSH_VM_NATIVE_UPDATE") != "1" || (requested != "5.00.0" && requested != "5.00.1") {
			t.Fatal("native registration expected version is outside the bounded update fixture")
		}
		version = requested
	}
	wire, err := isolatedSSHVMNativeCommand(t, ctx, label, "/usr/bin/dpkg-query", "-W", "-f=${Package}|${Status}|${Version}|${Architecture}", name)
	if err != nil || string(wire) != name+"|install ok installed|"+version+"|amd64" || (before != nil && !bytes.Equal(wire, before)) {
		t.Fatal("selected native package registration is not exactly preserved", err, string(wire))
	}
	return bytes.Clone(wire)
}

func isolatedSSHVMRequireRetentionBarrier(t *testing.T) {
	t.Helper()
	const name = "/var/lib/syswarden/removal-in-progress-v1"
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("explicit preparation did not retain the private regular removal barrier", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 || stat.Mode&07777 != 0600 {
		t.Fatal("removal barrier ownership or link count changed")
	}
	wire, err := os.ReadFile(name)
	if err != nil || string(wire) != "SYSWARDEN_REMOVAL_V1\nstate=in-progress\n" {
		t.Fatal("explicit preparation did not retain the exact removal barrier", err)
	}
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(root.WriteFile("retention-preparation-barrier", wire, 0600), root.Close()); err != nil {
		t.Fatal(err)
	}
}

func isolatedSSHVMEraseInvocation(name, mode string) (string, []string) {
	switch mode {
	case "uninstall":
		return "/opt/syswarden/bin/syswarden-cli", []string{"uninstall"}
	case "dpkg-remove", "dpkg-remove-later-purge":
		return "/usr/bin/dpkg", []string{"--remove", name}
	case "dpkg-purge":
		return "/usr/bin/dpkg", []string{"--purge", name}
	case "apt-remove", "apt-remove-later-purge":
		return "/usr/bin/apt-get", []string{"--yes", "--no-auto-remove", "remove", name}
	case "apt-purge":
		return "/usr/bin/apt-get", []string{"--yes", "--no-auto-remove", "purge", name}
	default:
		return "", nil
	}
}

func isolatedSSHVMNativeErase(t *testing.T, ctx context.Context, backend net.Listener, restored ActivationCompletion) {
	t.Helper()
	name, mode := isolatedSSHVMNativePackage(t)
	before := isolatedSSHVMAdminSnapshot(t, ctx, "before-erase")
	var registration []byte
	if name != "standalone" {
		registration = isolatedSSHVMRequireInstalledRegistration(t, ctx, "before-erase-product-registration", name, nil)
	}
	var payload []byte
	var err error
	if name == "standalone" {
		payload = []byte("/opt/syswarden/bin/syswarden-cli\n/opt/syswarden/bin/syswarden-core\n/opt/syswarden/bin/syswarden-tui\n/opt/syswarden/signatures.json\n/usr/share/bash-completion/completions/syswarden\n/usr/lib/syswarden/cron-writer.lock\n/usr/local/bin/syswarden\n/usr/local/bin/syswarden-tui\n")
	} else {
		payload, err = isolatedSSHVMNativeCommand(t, ctx, "installed-payload", "/usr/bin/dpkg-query", "-L", name)
		if err != nil {
			t.Fatal(err)
		}
	}
	rootBefore, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	owned := []string{}
	standaloneOriginals := map[string]os.FileInfo{}
	for _, path := range strings.Split(string(payload), "\n") {
		if path == "" || path == "/." {
			continue
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			t.Fatal("invalid native payload inventory")
		}
		info, err := rootBefore.Lstat(strings.TrimPrefix(path, "/"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			owned = append(owned, path)
			if name == "standalone" && strings.HasPrefix(path, "/opt/syswarden/") {
				standaloneOriginals[strings.TrimPrefix(path, "/opt/syswarden/")] = info
			}
		}
	}
	if err := rootBefore.Close(); err != nil {
		t.Fatal(err)
	}
	if len(owned) == 0 {
		t.Fatal("native payload inventory is empty")
	}
	retained := map[string]os.FileInfo{}
	for _, file := range restored.RetainedBackups {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		retained[file] = info
	}
	executable, args := isolatedSSHVMEraseInvocation(name, mode)
	output, err := isolatedSSHVMNativeCommand(t, ctx, "native-erase-first", executable, args...)
	if err != nil {
		if !bytes.Contains(output, []byte("--retain-operator-config")) {
			t.Fatal("native erase refused outside reviewed operator-retention boundary", err, string(output))
		}
		if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, ctx, "after-retention-refusal")) {
			t.Fatal("operator-retention refusal changed unrelated protection")
		}
		if name != "standalone" {
			isolatedSSHVMRequireInstalledRegistration(t, ctx, "after-retention-refusal-product-registration", name, registration)
			if _, err := os.Lstat("/var/lib/syswarden/removal-in-progress-v1"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("read-only native retention refusal published a removal barrier", err)
			}
			wire, prepareErr := isolatedSSHVMNativeCommand(t, ctx, "prepare-retention-recovery", "/opt/syswarden/bin/syswarden-cli", "prepare-package-removal")
			var refused *exec.ExitError
			if !errors.As(prepareErr, &refused) || refused.ExitCode() != 1 ||
				!bytes.Contains(wire, []byte("refusing native package erase while generated file retirement is incomplete; the CLI and removal barrier must remain available:")) ||
				!bytes.Contains(wire, []byte(`unretired artifact remains at "/etc/syswarden/config/modules/05-ssh.toml"`)) ||
				!bytes.Contains(wire, []byte("--retain-operator-config")) {
				t.Fatal("explicit native preparation did not retain its bounded review barrier", prepareErr, string(wire))
			}
			isolatedSSHVMRequireRetentionBarrier(t)
			isolatedSSHVMRequireInstalledRegistration(t, ctx, "after-preparation-product-registration", name, registration)
			if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, ctx, "after-retention-preparation")) {
				t.Fatal("explicit retention preparation changed unrelated protection")
			}
		}
		isolatedSSHVMRetainOperatorConfiguration(t, ctx)
		if name != "standalone" {
			isolatedSSHVMRequireInstalledRegistration(t, ctx, "before-erase-retry-product-registration", name, registration)
		}
		output, err = isolatedSSHVMNativeCommand(t, ctx, "native-erase-retry", executable, args...)
		if err != nil {
			t.Fatal("native erase after explicit retention", err, string(output))
		}
	}
	if name == "standalone" {
		isolatedSSHVMRequireStandaloneRegistrationAbsent(t, ctx, "after-erase-product-registration")
	} else {
		isolatedSSHVMRequireErasedRegistration(t, ctx, "after-erase-product-registration", name, mode)
	}
	if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, ctx, "after-erase")) {
		t.Fatal("native erase changed unrelated protection")
	}
	summary, err := InspectRemovalEvidence(ctx)
	if err != nil || !summary.EvidenceRetired || len(summary.BackupPaths) != 1 || len(summary.OperatorPaths) != 3 {
		t.Fatal("native erase lost deliberate SSH recovery backups", summary, err)
	}
	for source, original := range retained {
		if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("native erase left an active recovery source", source, err)
		}
		saved, err := os.Stat(filepath.Join(summary.BackupPaths[0], filepath.Base(source)))
		if err != nil || !os.SameFile(original, saved) {
			t.Fatal("native erase replaced recovery inode", source, err)
		}
	}
	for _, name := range []string{"/opt/syswarden", "/usr/local/bin/syswarden", "/usr/local/bin/syswarden-tui", "/var/log/syswarden", "/var/lib/syswarden", "/usr/lib/syswarden/cron-writer.lock"} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("native erase is incomplete; product remnant remains", name, err)
		}
	}
	rootAfter, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range owned {
		// The synthetic operator's explicit SSH selection stays at its original
		// path through the separately approved retention decision.
		if path == "/etc/syswarden/config/modules/05-ssh.toml" {
			continue
		}
		if _, err := rootAfter.Lstat(strings.TrimPrefix(path, "/")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("native-owned payload remains after erase", path, err)
		}
	}
	if err := rootAfter.Close(); err != nil {
		t.Fatal(err)
	}
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	isolatedSSHVMReloadAdministrator(t, ctx, "ssh-reload-after-erase")
	// A completed kill command is not a listener-readiness or access proof.
	// Authenticate independently only after the new kernel generation exists.
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, ctx, "after-ssh-reload")) {
		t.Fatal("SSH reload changed unrelated protection")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	before["first-boot-id"] = string(boot)
	state, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if name == "standalone" {
		saved := isolatedSSHVMStandaloneBackup(t, standaloneOriginals)
		wire, err := json.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile("standalone-payload-state.json", wire, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.WriteFile("administrator-state.json", state, 0600); err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(struct {
		Package string `json:"package"`
		Mode    string `json:"mode"`
	}{name, mode})
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("erase-request.json", request, 0600); err != nil {
		t.Fatal(err)
	}
	// The product CLI and all target mutation commands are now gone. Export only
	// the synthetic client fixture for a separately recorded reboot controller.
	key, err := isolatedSSHFixtureClientKey(t)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := root.WriteFile("reboot-client", key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("phase", []byte("post-removal\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("actual native package erase, SSH reload, original access and exact backup preservation passed", name, mode)
}

func TestSSHIsolatedVMPostRemovalRebootOracle(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_VM_POST_REMOVAL_REBOOT") != "1" {
		t.Skip("requires the separately booted private removal guest")
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	for _, name := range []string{"/opt/syswarden", "/usr/local/bin/syswarden", "/usr/local/bin/syswarden-tui", "/var/log/syswarden", "/var/lib/syswarden", "/usr/lib/syswarden/cron-writer.lock", DropInPath} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("product state returned after reboot", name, err)
		}
	}
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	wire, err := root.ReadFile("administrator-state.json")
	if err != nil {
		t.Fatal(err)
	}
	var before map[string]string
	if err := json.Unmarshal(wire, &before); err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || string(boot) == before["first-boot-id"] || before["first-boot-id"] == "" {
		t.Fatal("separate kernel boot was not observed", err)
	}
	delete(before, "first-boot-id")
	if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, t.Context(), "after-reboot")) {
		t.Fatal("reboot changed unrelated administrator protection")
	}
	summary, err := InspectRemovalEvidence(t.Context())
	if err != nil || !summary.EvidenceRetired || len(summary.BackupPaths) != 1 || len(summary.OperatorPaths) != 3 {
		t.Fatal("reboot lost retired evidence", summary, err)
	}
	saved, err := root.ReadFile("standalone-payload-state.json")
	if err == nil {
		var expected map[string]string
		if err := json.Unmarshal(saved, &expected); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(expected, isolatedSSHVMStandaloneBackup(t, nil)) {
			t.Fatal("standalone private payload changed across reboot")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	if _, err := os.Lstat("/run/syswarden-ssh-native-oracle/client"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reboot controller key was not removed before fresh access")
	}
	isolatedSSHVMVerifyRebootedErase(t, root, before, backend)
	t.Log("separate kernel reboot preserved private SSH backups and fresh original administrator access")
}

// A later purge is a separate native operation after the removed guest has
// booted again. A third boot must validate its durable result independently.
func isolatedSSHVMVerifyRebootedErase(t *testing.T, root *os.Root, before map[string]string, backend net.Listener) {
	t.Helper()
	wire, err := root.ReadFile("erase-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var request struct {
		Package string `json:"package"`
		Mode    string `json:"mode"`
	}
	if err := json.Unmarshal(wire, &request); err != nil {
		t.Fatal(err)
	}
	if request.Mode == "uninstall" {
		if request.Package != "standalone" {
			t.Fatal("standalone reboot requires a standalone erase request")
		}
		isolatedSSHVMRequireStandaloneRegistrationAbsent(t, t.Context(), "after-reboot-product-registration")
		isolatedSSHVMRequireNoMaintainerScripts(t, "syswarden", "syswarden-base")
		return
	}
	if request.Mode != "dpkg-remove-later-purge" && request.Mode != "apt-remove-later-purge" {
		isolatedSSHVMRequireErasedRegistration(t, t.Context(), "after-reboot-product-registration", request.Package, request.Mode)
		isolatedSSHVMRequireNoMaintainerScripts(t, request.Package)
		return
	}
	phase, err := root.ReadFile("phase")
	if err != nil {
		t.Fatal(err)
	}
	mode := "dpkg-purge"
	if request.Mode == "apt-remove-later-purge" {
		mode = "apt-purge"
	}
	if string(phase) == "post-purge\n" {
		isolatedSSHVMRequireErasedRegistration(t, t.Context(), "after-purge-reboot-product-registration", request.Package, mode)
		isolatedSSHVMRequireNoMaintainerScripts(t, request.Package)
		t.Log("separate third kernel boot preserved later purge and original administrator access", request.Package, request.Mode)
		return
	}
	if string(phase) != "post-removal\n" {
		t.Fatal("later purge did not start from the separately booted removal state")
	}
	isolatedSSHVMRequireErasedRegistration(t, t.Context(), "before-later-purge-product-registration", request.Package, request.Mode)
	executable, args := isolatedSSHVMEraseInvocation(request.Package, mode)
	wire, err = isolatedSSHVMNativeCommand(t, t.Context(), "native-later-purge", executable, args...)
	if err != nil {
		t.Fatal("separate later native purge failed", err, string(wire))
	}
	isolatedSSHVMRequireErasedRegistration(t, t.Context(), "after-later-purge-product-registration", request.Package, mode)
	if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, t.Context(), "after-later-purge")) {
		t.Fatal("later purge changed unrelated administrator protection")
	}
	summary, err := InspectRemovalEvidence(t.Context())
	if err != nil || !summary.EvidenceRetired || len(summary.BackupPaths) != 1 || len(summary.OperatorPaths) != 3 {
		t.Fatal("later purge lost deliberately retained SSH evidence", summary, err)
	}
	for _, name := range []string{"/opt/syswarden", "/usr/local/bin/syswarden", "/usr/local/bin/syswarden-tui", "/var/log/syswarden", "/var/lib/syswarden", "/usr/lib/syswarden/cron-writer.lock", DropInPath} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("later purge left active product state", name, err)
		}
	}
	isolatedSSHVMReloadAdministrator(t, t.Context(), "ssh-reload-after-later-purge")
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
	if !reflect.DeepEqual(before, isolatedSSHVMAdminSnapshot(t, t.Context(), "after-later-purge-ssh-reload")) {
		t.Fatal("SSH reload after later purge changed administrator protection")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	before["first-boot-id"] = string(boot)
	state, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("administrator-state.json", state, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := isolatedSSHFixtureClientKey(t)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := root.WriteFile("reboot-client", key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("phase", []byte("post-purge\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("separate later native purge, administrator SSH reload and fresh original access passed; third reboot still required", request.Package, request.Mode)
}

// Debian can retain the vendor postrm under dpkg's info directory after the
// active payload is gone. Check the four control scripts shipped in the DEB.
func isolatedSSHVMRequireNoMaintainerScripts(t *testing.T, packages ...string) {
	t.Helper()
	info, err := os.OpenRoot("/var/lib/dpkg/info")
	if err != nil {
		t.Fatal(err)
	}
	defer info.Close()
	for _, name := range packages {
		if err := isolatedSSHVMDebianScriptResidue(info, name); err != nil {
			t.Fatal(err)
		}
	}
}

func isolatedSSHVMDebianScriptResidue(info *os.Root, name string) error {
	if name != "syswarden" && name != "syswarden-base" {
		return errors.New("unknown native package identity")
	}
	for _, identity := range []string{name, name + ":amd64"} {
		for _, script := range []string{"preinst", "postinst", "prerm", "postrm"} {
			leaf := identity + "." + script
			_, err := info.Lstat(leaf)
			if err == nil {
				return fmt.Errorf("incomplete product removal: dpkg retains %s", leaf)
			}
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func TestSSHVMTerminalMaintainerScripts(t *testing.T) {
	info, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer info.Close()
	for _, name := range []string{"syswarden-agent.postrm", "syswarden.extra.postrm", "syswarden-base.list"} {
		if err := info.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := isolatedSSHVMDebianScriptResidue(info, "syswarden"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"syswarden-base.postrm", "syswarden-base:amd64.prerm"} {
		if name == "syswarden-base.postrm" {
			err = info.WriteFile(name, []byte("#!/bin/sh\n"), 0600)
		} else {
			err = info.Symlink("missing", name)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := isolatedSSHVMDebianScriptResidue(info, "syswarden-base"); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatal("unresolved package control script was accepted", name, err)
		}
		if err := info.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := isolatedSSHVMDebianScriptResidue(info, "syswarden-base"); err != nil {
		t.Fatal(err)
	}
}

func isolatedSSHVMRequireStandaloneRegistrationAbsent(t *testing.T, ctx context.Context, label string) {
	t.Helper()
	for _, name := range []string{"syswarden", "syswarden-base"} {
		isolatedSSHVMRequireErasedRegistration(t, ctx, label+"-"+name, name, "uninstall")
	}
}

func isolatedSSHVMRequireErasedRegistration(t *testing.T, ctx context.Context, label, name, mode string) {
	t.Helper()
	if name != "syswarden" && name != "syswarden-base" {
		t.Fatal("native registration oracle requires the selected package identity")
	}
	wire, err := isolatedSSHVMNativeCommand(t, ctx, label, "/usr/bin/dpkg-query", "-W", "-f=${Package}|${Status}|${Version}|${Architecture}", name)
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			t.Fatal("native registration query did not complete", err)
		}
		code = exit.ExitCode()
	}
	if !isolatedSSHVMRegistrationMatches(name, mode, code, string(wire)) {
		t.Fatalf("unexpected %s registration for %s after dpkg-query exit %d: %q", mode, name, code, wire)
	}
}

func isolatedSSHVMRegistrationMatches(name, mode string, code int, output string) bool {
	switch mode {
	case "dpkg-remove-later-purge", "apt-remove-later-purge":
		// This fixture exercises a later purge of a residual registration.
		return code == 0 && output == name+"|deinstall ok config-files|5.00.1|amd64"
	case "dpkg-remove", "apt-remove":
		// Exact installation and the native remove invocation are already witnessed.
		// Debian automatically purges a package with neither conffiles nor a postrm.
		if code == 0 && output == name+"|deinstall ok config-files|5.00.1|amd64" {
			return true
		}
		fallthrough
	case "dpkg-purge", "apt-purge", "uninstall":
		return (code == 0 && output == name+"|unknown ok not-installed||") ||
			(code == 1 && output == "dpkg-query: no packages found matching "+name+"\n")
	default:
		return false
	}
}

func TestSSHVMTerminalRegistration(t *testing.T) {
	const removed = "syswarden|deinstall ok config-files|5.00.1|amd64"
	const absent = "syswarden|unknown ok not-installed||"
	const missing = "dpkg-query: no packages found matching syswarden\n"
	for _, tc := range []struct {
		label, mode string
		code        int
		output      string
		valid       bool
	}{
		{"APT remove", "apt-remove", 0, removed, true},
		{"dpkg remove", "dpkg-remove", 0, removed, true},
		{"APT delayed purge", "apt-remove-later-purge", 0, removed, true},
		{"dpkg delayed purge", "dpkg-remove-later-purge", 0, removed, true},
		{"automatic purge after witnessed APT remove", "apt-remove", 1, missing, true},
		{"automatic purge after witnessed dpkg remove", "dpkg-remove", 0, absent, true},
		{"delayed purge requires residual state", "dpkg-remove-later-purge", 0, absent, false},
		{"wrong candidate", "dpkg-remove", 0, "syswarden|deinstall ok config-files|5.00.0|amd64", false},
		{"dpkg purge", "dpkg-purge", 0, absent, true},
		{"APT purge", "apt-purge", 1, missing, true},
		{"residual registration after purge", "dpkg-purge", 0, removed, false},
		{"known standalone name", "uninstall", 0, absent, true},
		{"unknown standalone name", "uninstall", 1, missing, true},
		{"mismatched query exit", "uninstall", 0, missing, false},
		{"query error", "uninstall", 2, missing, false},
		{"signal", "uninstall", -1, missing, false},
		{"unrelated error", "uninstall", 1, "dpkg-query: cannot read database\n", false},
		{"additional diagnostic", "apt-purge", 1, missing + "unexpected warning\n", false},
		{"different package", "uninstall", 1, "dpkg-query: no packages found matching syswarden-base\n", false},
		{"different row", "dpkg-purge", 0, "syswarden-base|unknown ok not-installed||", false},
		{"unknown operation", "invalid", 0, absent, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if isolatedSSHVMRegistrationMatches("syswarden", tc.mode, tc.code, tc.output) != tc.valid {
				t.Fatalf("unexpected %s classification for query exit %d and output %q", tc.mode, tc.code, tc.output)
			}
		})
	}
}

func isolatedSSHVMStandaloneBackup(t *testing.T, originals map[string]os.FileInfo) map[string]string {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	root, err := os.OpenRoot("/var/backups/syswarden-retired-v1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	directory, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := directory.ReadDir(33)
	if closeErr := directory.Close(); err != nil || closeErr != nil || len(entries) > 32 {
		t.Fatal("unbounded private recovery inventory", err, closeErr)
	}
	name := ""
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "standalone-payload-") {
			if name != "" || !entry.IsDir() {
				t.Fatal("ambiguous standalone recovery capsule")
			}
			name = entry.Name()
		}
	}
	if name == "" {
		t.Fatal("standalone payload backup is missing")
	}
	result := map[string]string{}
	for _, relative := range []string{"bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json"} {
		path := name + "/" + relative
		info, err := root.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<20 {
			t.Fatal("private standalone payload is unsafe", err)
		}
		if originals != nil && (originals[relative] == nil || !os.SameFile(originals[relative], info)) {
			t.Fatal("standalone payload inode was replaced")
		}
		wire, err := root.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("missing private payload metadata")
		}
		result[path] = fmt.Sprintf("%s:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d", digestBytes(wire), stat.Dev, stat.Ino, stat.Mode, stat.Uid, stat.Gid, stat.Nlink, stat.Size, stat.Mtim.Sec, stat.Mtim.Nsec, stat.Ctim.Sec, stat.Ctim.Nsec)
	}
	return result
}

func isolatedSSHVMObserveListeners(ctx context.Context) (ListenerSummary, error) {
	capture := &sshListenerCapture{}
	process, err := observeSystemdProcessContext(ctx, func(ctx context.Context, binding *sshProcessBinding) sshProcessLease {
		return &sshListenerProcessLease{sshProcessLease: binding, ctx: ctx, read: binding.listeners, capture: capture}
	})
	if err != nil {
		return ListenerSummary{}, err
	}
	return summarizeSSHListeners(process, capture)
}

func isolatedSSHVMReloadAdministrator(t *testing.T, ctx context.Context, label string) {
	t.Helper()
	beforeReload, err := isolatedSSHVMObserveListeners(ctx)
	if err != nil {
		t.Fatal("observe original administrator listener before reload", err)
	}
	wire, err := isolatedSSHVMNativeCommand(t, ctx, label, "/usr/bin/systemctl", "reload", "ssh.service")
	if err != nil {
		t.Fatal("administrator SSH reload after erase", err, string(wire))
	}
	ready, cancelReady := context.WithTimeout(ctx, 15*time.Second)
	defer cancelReady()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		afterReload, err := isolatedSSHVMObserveListeners(ready)
		if err == nil && afterReload.TCPListenersObserved && afterReload.ListenerCount == beforeReload.ListenerCount && afterReload.SocketsSHA256 != beforeReload.SocketsSHA256 {
			break
		}
		select {
		case <-ready.Done():
			t.Fatal("administrator reload did not establish a new observed listener generation", err, ready.Err())
		case <-ticker.C:
		}
	}
}
