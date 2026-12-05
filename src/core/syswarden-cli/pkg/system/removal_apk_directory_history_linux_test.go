//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"syswarden-cli/config"
	"testing"
)

func TestAPKDirectoryHistoryRequiresSingleSuccessfulOfflineInstallation(t *testing.T) {
	template := "(1/1) Installing syswarden (4.10.4)\nExecuting syswarden-4.10.4.pre-install\nExecuting syswarden-4.10.4.post-install\nService-manager runtime is offline; host configuration is deferred until an explicit online install.\nOK: 160 MiB in 128 packages\n"
	for _, tc := range []struct {
		name, log string
		count     int
		want      bool
	}{
		{"exact", template, 128, true}, {"original cache message", "WARNING: opening from cache local: No such file or directory\n" + template, 128, true},
		{"missing preinstall", strings.Replace(template, "Executing syswarden-4.10.4.pre-install\n", "", 1), 128, false},
		{"native script failure", strings.Replace(template, "OK:", "ERROR: script exited 1\nOK:", 1), 128, false},
		{"additional mutation", template + "Installing additional package\n", 128, false}, {"different count", template, 127, false},
		{"other architecture release", strings.ReplaceAll(template, "4.10.4", "4.10.3"), 128, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if apkHistoricalInstallLog([]byte(tc.log), tc.count) != tc.want {
				t.Fatal("incorrect original transcript decision")
			}
		})
	}
}

func TestAPKDirectoryHistoryPreservesNativeCompetingOwnership(t *testing.T) {
	for _, tc := range []struct {
		path     string
		conflict bool
	}{{"etc/syswarden", false}, {"etc/syswarden/config/modules/admin.toml", false}, {"var/lib/syswarden-other", false}, {"etc/syswarden/tls", true}, {"etc/syswarden/lists/admin", true}, {"var/lib/syswarden/user", true}} {
		r := map[string]apkLauncherRegistration{"admin": {entries: map[string]apkLauncherRegisteredEntry{tc.path: {}}}}
		if (apkHistoryUnclaimedDirectories(r) != nil) != tc.conflict {
			t.Fatalf("incorrect claimant decision for %s", tc.path)
		}
	}
}

func TestAPKDirectoryHistoryRejectsInventedSourceScript(t *testing.T) {
	var wire bytes.Buffer
	writer := tar.NewWriter(&wire)
	fake := []byte("mkdir -p /etc/syswarden/lists\n")
	if err := writer.WriteHeader(&tar.Header{Name: "syswarden-4.10.4." + apkRetentionFixtureChecksum + ".pre-install", Size: int64(len(fake)), Mode: 0755}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(fake); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if checkAPKHistoricalScriptRegistry(wire.Bytes(), apkLauncherRegistration{name: "syswarden", version: "4.10.4", checksum: apkRetentionFixtureChecksum}, apkHistoricalSourceScripts(), "pre-install") == nil {
		t.Fatal("accepted unverified creator script")
	}
}

func TestAPKDirectoryHistoryRequiresCreationDuringNativeInstall(t *testing.T) {
	stamp := func(s int64, ns uint32) config.APKHookFileGeneration {
		return config.APKHookFileGeneration{BirthSeconds: s, BirthNanoseconds: ns}
	}
	start, end := stamp(101, 12), stamp(101, 80)
	for _, tc := range []struct {
		name     string
		observed config.APKHookFileGeneration
		want     bool
	}{
		{"prior administrator directory", stamp(100, 999999999), false},
		{"indistinguishable from initial transcript", start, false},
		{"inside package transaction", stamp(101, 45), true},
		{"indistinguishable from committed database", end, false},
		{"created after commit", stamp(102, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if apkHistoryBirthWithinInstall(start, tc.observed, end) != tc.want {
				t.Fatal("incorrect directory creation boundary")
			}
		})
	}
}

func TestAPKDirectoryHistoryTerminalJSONBindsExecutionAndSeparateApproval(t *testing.T) {
	execution := strings.Repeat("a", 64)
	approval := strings.Repeat("b", 64)
	d := apkSourceDirectoryDisposition{execution: execution}
	raw, err := d.closure(approval)
	if err != nil {
		t.Fatal(err)
	}
	var record apkSourceDirectoryClosure
	if err := decodeAPKTransitionJSON(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.Execution != execution || record.Approval != approval || record.Schema != "syswarden-archived-apk-source-directories-closure/v1" {
		t.Fatal("terminal record lost its original binding")
	}
}

func TestAPKDirectoryHistoryBothRegistriesBindOriginalCreator(t *testing.T) {
	source := apkLauncherRegistration{name: "syswarden", version: "4.10.4", checksum: apkRetentionFixtureChecksum}
	digest, err := base64.StdEncoding.DecodeString(source.checksum[2:])
	if err != nil {
		t.Fatal(err)
	}
	x := "X1" + hex.EncodeToString(digest)
	prefix := source.name + "-" + source.version + "."
	body := []byte("#!/bin/sh\nexit 0\n")
	scripts := []nativeUpdateScript{{".pre-install", int64(len(body)), apkTransitionDigest(body)}}
	for _, tc := range []struct {
		name          string
		entries       []string
		before, after bool
	}{
		{"unrelated", []string{"admin-1.Q1BBBBBBBBBBBBBBBBBBBBBBBBBBA=.post-install"}, true, false},
		{"other actions", []string{prefix + x + ".pre-upgrade"}, true, false},
		{"canonical old", []string{prefix + source.checksum + ".pre-install"}, false, true},
		{"canonical new", []string{prefix + x + ".pre-install", prefix + x + ".post-install"}, false, true},
		{"two encodings", []string{prefix + x + ".pre-install", prefix + source.checksum + ".pre-install"}, false, false},
		{"foreign display", []string{"admin-1." + x + ".pre-install"}, false, false},
		{"foreign equivalent suffix", []string{prefix + x + ".pre-install", "admin-1." + x + "x.pre-install"}, false, false},
		{"foreign identity", []string{prefix + "Q1BBBBBBBBBBBBBBBBBBBBBBBBBBA=.pre-install"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			w := tar.NewWriter(&wire)
			for _, name := range tc.entries {
				if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(body))}); err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(body); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := checkAPKHistoricalScriptRegistry(wire.Bytes(), source, nil, "pre-install"); (err == nil) != tc.before {
				t.Fatal("incorrect before-image decision", err)
			}
			if err := checkAPKHistoricalScriptRegistry(wire.Bytes(), source, scripts, "pre-install"); (err == nil) != tc.after {
				t.Fatal("incorrect after-image decision", err)
			}
		})
	}
}

func TestAPKDirectoryHistoryUsesUnchangedRegisteredManager(t *testing.T) {
	manager := "P:apk-tools\nV:3.0.8-r0\nA:x86_64\nC:Q1BBBBBBBBBBBBBBBBBBBBBBBBBBA="
	source := "\n\nP:syswarden\nV:4.10.4\nA:x86_64\nC:" + apkRetentionFixtureChecksum
	_, version, err := apkHistoryRegistrationChange([]byte(manager), []byte(manager+source))
	if err != nil || version != "3.0.8-r0" {
		t.Fatal("registered manager version lost", err)
	}
	for _, after := range []string{
		strings.Replace(manager, "3.0.8-r0", "2.14.4-r1", 1) + source,
		manager + source + "\n\nP:admin\nV:1\nC:" + apkRetentionFixtureChecksum,
	} {
		if _, _, err := apkHistoryRegistrationChange([]byte(manager), []byte(after)); err == nil {
			t.Fatal("mutated installation accepted")
		}
	}
	prior := manager + "\n\nP:other\nV:1\nC:" + apkRetentionFixtureChecksum
	if _, _, err := apkHistoryRegistrationChange([]byte(prior), []byte(prior+source)); err == nil {
		t.Fatal("ambiguous native lookup could grant directory ownership")
	}
}
