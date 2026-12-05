//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

// The public v4.10.4 pre-install conditionally creates its directories. Its
// identity alone cannot distinguish a pre-existing directory on a given host.
const apkDirectorySourceScript = "463435701de5eeb7a12e552b32bc5b57b7d9ea324a2c2a51201ecb53eb84f5ff"

var apkHistoryDirectoryNames = [...]string{"/etc/syswarden/lists", "/etc/syswarden/tls", "/var/lib/syswarden"}
var apkHistoryParentNames = [...]string{"/etc/syswarden", "/etc/syswarden/config", "/etc/syswarden/config/modules"}

// APKDirectoryHistoryRequest identifies independently retained, read-only
// before and after images, the original log and the independently signed
// per-directory kernel evidence from that installation.
type APKDirectoryHistoryRequest struct {
	Execution, BeforeRoot, BeforeSHA256, AfterRoot, AfterSHA256, InstallationLog, Witness string
}

type apkHistoryDirectoryOriginal struct {
	Path       string                       `json:"path"`
	Inode      uint64                       `json:"inode"`
	Generation config.APKHookFileGeneration `json:"generation"`
}

type apkDirectoryHistory struct {
	Witness                     apkSourceWitnessResult         `json:"independent_kernel_attribution"`
	TranscriptGeneration        config.APKHookFileGeneration   `json:"installation_transcript_generation"`
	InstalledDatabaseGeneration config.APKHookFileGeneration   `json:"committed_apk_database_generation"`
	Before                      string                         `json:"before_image_sha256"`
	After                       string                         `json:"after_image_sha256"`
	Volume                      string                         `json:"ext4_volume"`
	Log                         string                         `json:"installation_log"`
	LogSHA256                   string                         `json:"installation_log_sha256"`
	Script                      string                         `json:"pre_install_sha256"`
	SourceRecord                string                         `json:"source_registration_sha256"`
	SourceChecksum              string                         `json:"source_apk_checksum"`
	Directories                 [3]apkHistoryDirectoryOriginal `json:"created_directories"`
}

func apkHistoryRegistrationChange(before, after []byte) (apkLauncherRegistration, string, error) {
	var zero apkLauncherRegistration
	prior, err := parseAPKLauncherRegistrations(before)
	if err != nil {
		return zero, "", err
	}
	current, err := parseAPKLauncherRegistrations(after)
	if err != nil {
		return zero, "", err
	}
	source, found := current["syswarden"]
	if _, exists := prior["syswarden"]; exists || !found || len(prior)+1 != len(current) || source.version != "4.10.4" || source.architecture != "x86_64" || source.flags != "" && source.flags != "S" {
		return zero, "", errors.New("backups do not bracket exactly one initial historical APK installation")
	}
	if _, found := current["syswarden-base"]; found {
		return zero, "", errors.New("historical backup has a competing product registration")
	}
	for name, old := range prior {
		if now, ok := current[name]; !ok || now.raw != old.raw {
			return zero, "", errors.New("unrelated package registration changed between the installation backups")
		}
	}
	if err := checkAPKScriptRegistration(current, source); err != nil {
		return zero, "", err
	}
	// The check above requires byte-identical apk-tools registrations in both images.
	return source, current["apk-tools"].version, apkHistoryUnclaimedDirectories(current)
}

func apkHistoryUnclaimedDirectories(records map[string]apkLauncherRegistration) error {
	for _, owner := range records {
		for path := range owner.entries {
			for _, name := range apkHistoryDirectoryNames {
				root := strings.TrimPrefix(name, "/")
				if path == root || strings.HasPrefix(path, root+"/") {
					return errors.New("a native package claims an APK historical directory or descendant")
				}
			}
		}
	}
	return nil
}

func apkHistoricalInstallLog(raw []byte, count int) bool {
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	for len(lines) > 0 && strings.HasPrefix(lines[0], "WARNING: opening from cache ") && strings.HasSuffix(lines[0], ": No such file or directory") {
		lines = lines[1:]
	}
	if len(lines) != 5 || !slices.Equal(lines[:4], []string{"(1/1) Installing syswarden (4.10.4)", "Executing syswarden-4.10.4.pre-install", "Executing syswarden-4.10.4.post-install", "Service-manager runtime is offline; host configuration is deferred until an explicit online install."}) {
		return false
	}
	end := strings.Fields(lines[4])
	return len(end) == 6 && end[0] == "OK:" && regexp.MustCompile(`^[0-9]+$`).MatchString(end[1]) && end[2] == "MiB" && end[3] == "in" && end[4] == fmt.Sprint(count) && end[5] == "packages"
}

func apkHistoryScriptRegistry(v debHistoryVolume, version string) ([]byte, error) {
	const limit = 16 << 20
	raw, _, err := readAPKScriptRegistry(version, limit, func(name string) ([]byte, error) {
		name = "/" + name
		f, err := v.open(name)
		if err == unix.ENOENT {
			return nil, errAPKLauncherLeafAbsent
		}
		if err != nil {
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		_, data, err := v.file(name, 0644, limit)
		return data, err
	})
	return raw, err
}

func apkHistoryDirectory(file *os.File, name string) (apkHistoryDirectoryOriginal, error) {
	var out apkHistoryDirectoryOriginal
	info, err := file.Stat()
	if err != nil {
		return out, err
	}
	id, err := apkLauncherIdentity(info)
	if err != nil || id.Mode != unix.S_IFDIR|0750 || id.UID != 0 || id.GID != 0 {
		return out, errors.New("historical APK directory has changed metadata")
	}
	n, err := unix.Flistxattr(int(file.Fd()), nil)
	if err != nil || n != 0 {
		return out, errors.New("historical APK directory has additional attributes")
	}
	gen, err := config.ObserveAPKHookFileGeneration(file)
	return apkHistoryDirectoryOriginal{name, id.Inode, gen}, err
}

func apkHistoryAfterDirectory(v debHistoryVolume, name string) (apkHistoryDirectoryOriginal, error) {
	var out apkHistoryDirectoryOriginal
	f, err := v.open(name)
	if err != nil {
		return out, err
	}
	defer f.Close()
	out, err = apkHistoryDirectory(f, name)
	if err != nil {
		return out, err
	}
	children, err := f.Readdirnames(3)
	want := []string(nil)
	if name == "/var/lib/syswarden" {
		want = []string{"ui"}
	}
	if err != nil && !errors.Is(err, io.EOF) || !slices.Equal(children, want) {
		return out, errors.New("historical post-install directory membership is ambiguous")
	}
	if len(want) != 0 {
		child, err := v.open(name + "/ui")
		if err != nil {
			return out, err
		}
		defer child.Close()
		if _, err := apkHistoryDirectory(child, name+"/ui"); err != nil {
			return out, err
		}
		children, err := child.Readdirnames(1)
		if !errors.Is(err, io.EOF) || len(children) != 0 {
			return out, errors.New("historical UI state was not initially empty")
		}
	}
	return out, nil
}

func readAPKDirectoryHistory(ctx context.Context, r APKDirectoryHistoryRequest) (out apkDirectoryHistory, result error) {
	if !validSHA256(r.Execution) || !validSHA256(r.BeforeSHA256) || !validSHA256(r.AfterSHA256) || r.BeforeSHA256 == r.AfterSHA256 || r.BeforeRoot == r.AfterRoot || !filepath.IsAbs(r.InstallationLog) || filepath.Clean(r.InstallationLog) != r.InstallationLog || len(r.InstallationLog) > 4096 || !filepath.IsAbs(r.Witness) || filepath.Clean(r.Witness) != r.Witness || r.Witness == "/" || len(r.Witness) > 4096 {
		return out, errors.New("two distinct verified backups and an original installation log are required")
	}
	before, err := debHistoryOpenVolume(ctx, r.BeforeRoot, r.BeforeSHA256)
	if err != nil {
		return out, err
	}
	defer func() { result = errors.Join(result, before.root.Close()) }()
	after, err := debHistoryOpenVolume(ctx, r.AfterRoot, r.AfterSHA256)
	if err != nil {
		return out, err
	}
	defer func() { result = errors.Join(result, after.root.Close()) }()
	live, err := debHistoryOpenVolume(ctx, "/", "")
	if err != nil {
		return out, err
	}
	defer func() { result = errors.Join(result, live.root.Close()) }()
	if before.uuid != after.uuid || before.uuid != live.uuid || before.device == after.device || before.device == live.device || after.device == live.device {
		return out, errors.New("APK source and live views must be distinct devices of the same original ext4 volume")
	}
	for _, name := range []string{"/etc/syswarden", "/var/lib/syswarden", "/opt/syswarden", r.InstallationLog} {
		if err := before.absent(name); err != nil {
			return out, err
		}
	}
	_, prior, err := before.file("/lib/apk/db/installed", 0644, maximumAPKInstalledDatabaseSize)
	if err != nil {
		return out, err
	}
	installed, current, err := after.file("/lib/apk/db/installed", 0644, maximumAPKInstalledDatabaseSize)
	if err != nil {
		return out, err
	}
	source, version, err := apkHistoryRegistrationChange(prior, current)
	if err != nil {
		return out, err
	}
	priorScripts, err := apkHistoryScriptRegistry(before, version)
	if err != nil {
		return out, err
	}
	if err := checkAPKHistoricalScriptRegistry(priorScripts, source, nil, "pre-install"); err != nil {
		return out, err
	}
	scripts, err := apkHistoryScriptRegistry(after, version)
	if err != nil {
		return out, err
	}
	if err := checkAPKHistoricalScriptRegistry(scripts, source, apkHistoricalSourceScripts(), "pre-install"); err != nil {
		return out, err
	}
	info, log, err := after.file(r.InstallationLog, 0600, 32<<10)
	if err != nil {
		return out, err
	}
	if !apkHistoricalInstallLog(log, len(bytes.Split(bytes.TrimSpace(current), []byte("\n\n")))) {
		return out, errors.New("historical backup lacks an exact successful offline source installation transcript")
	}
	out = apkDirectoryHistory{TranscriptGeneration: info.Generation.Generation, InstalledDatabaseGeneration: installed.Generation.Generation, Before: r.BeforeSHA256, After: r.AfterSHA256, Volume: live.uuid, Log: r.InstallationLog, LogSHA256: info.SHA256, Script: apkDirectorySourceScript, SourceRecord: apkTransitionDigest([]byte(source.raw)), SourceChecksum: source.checksum}
	for i, name := range apkHistoryDirectoryNames {
		out.Directories[i], err = apkHistoryAfterDirectory(after, name)
		if err != nil {
			return out, err
		}
		if !apkHistoryBirthWithinInstall(out.TranscriptGeneration, out.Directories[i].Generation, out.InstalledDatabaseGeneration) {
			return out, errors.New("historical directory creation is outside the original native installation")
		}
	}
	out.Witness, err = readAPKDirectoryWitness(before, after, r.Witness, out)
	return out, err
}

// The installer opened its original transcript before running the pre-install
// hook. APK replaced its installed database after that hook. Equality cannot
// establish creation order on a filesystem with coarse timestamps.
func apkHistoryBirthWithinInstall(log, directory, database config.APKHookFileGeneration) bool {
	before := func(a, b config.APKHookFileGeneration) bool {
		return a.BirthSeconds < b.BirthSeconds || a.BirthSeconds == b.BirthSeconds && a.BirthNanoseconds < b.BirthNanoseconds
	}
	return before(log, directory) && before(directory, database)
}
