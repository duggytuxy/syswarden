//go:build linux

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeInactiveHistoricalFixture(t *testing.T) (nativeOpenRCObserver, nativeActivationBindingPlan) {
	t.Helper()
	host := nativeInactiveOpenRCFixture(t)
	for _, name := range []string{"var/lib/syswarden", "var/lib/syswarden/ui", "etc/syswarden/lists", "etc/syswarden/tls"} {
		path := filepath.Join(host.root, name)
		if err := os.MkdirAll(path, 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
	}
	sum, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
	source := &apkHistoricalSourceRecord{Contract: apkHistoricalSourceContract, Source: nativeUpdateArtifactRecord{Version: "v4.10.4", Artifact: updateArtifact{OS: "linux", Architecture: "amd64", Format: packageFormatAPK, Filename: "syswarden_4.10.4_x86_64.apk", Size: 1, SHA256: sum}, ManifestSHA256: sum, SignatureSHA256: sum, Archive: nativeUpdateArchive{MetadataSHA256: apkHistoricalMetadataSHA256, DependenciesSHA256: sum, Scripts: apkHistoricalSourceScripts(), Members: []nativeUpdateMember{{Path: qualificationPackageCLIPath, SHA256: sum}, {Path: nativeActivationCorePath, SHA256: other}}}}, APKChecksum: "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", RegistrationSHA256: sum, PayloadSHA256: sum, ScriptsSHA256: sum}
	original := nativeActivationBindingPlan{PackageName: "syswarden", InstalledVersion: "v4.10.4", Installed: nativeActivationRuntimeSnapshot{CLI: nativeActivationRuntimeFile{SHA256: sum}, Core: nativeActivationRuntimeFile{SHA256: other}}, HistoricalSource: source}
	return host, original
}

func TestNativeInactiveHistoricalDirectoriesRequireExactSourceAndStayReadOnly(t *testing.T) {
	host, original := nativeInactiveHistoricalFixture(t)
	if _, err := observeNativeInactiveOpenRCWith(t.Context(), host); err == nil {
		t.Fatal("ordinary inactive admission adopted historical state")
	}
	ctx, err := withNativeInactiveHistorical(t.Context(), host.root, original)
	if err != nil {
		t.Fatal(err)
	}
	first, err := observeNativeInactiveOpenRCWith(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	second, err := observeNativeInactiveOpenRCWith(ctx, host)
	if err != nil || first != second {
		t.Fatal("read-only historical state changed", err)
	}
	inherited, err := inheritNativeInactiveHistorical(t.Context(), ctx)
	if err != nil {
		t.Fatal(err)
	}
	third, err := observeNativeInactiveOpenRCWith(inherited, host)
	if err != nil || third != first {
		t.Fatal("independent revalidation lost its original context", err)
	}
	// Original proof data is copied, so later caller mutation grants no new state.
	original.HistoricalSource.Source.Version = "v9.00.0"
	if _, err := withNativeInactiveHistorical(t.Context(), host.root, original); err == nil {
		t.Fatal("wrong source version admitted")
	}
	if observed, err := observeNativeInactiveOpenRCWith(ctx, host); err != nil || observed != first {
		t.Fatal("caller changed retained immutable context", err)
	}
}

func TestNativeInactiveHistoricalDirectoriesRefuseDataAmbiguityAndUnsafeMetadata(t *testing.T) {
	for _, change := range []string{"ui-data", "tls-data", "list-data", "hidden-state", "foreign-directory", "symlink", "mode", "owner", "group", "missing-ui", "extra-config-root"} {
		t.Run(change, func(t *testing.T) {
			host, original := nativeInactiveHistoricalFixture(t)
			ctx, err := withNativeInactiveHistorical(t.Context(), host.root, original)
			if err != nil {
				t.Fatal(err)
			}
			ui := filepath.Join(host.root, "var/lib/syswarden/ui")
			switch change {
			case "ui-data":
				nativeOpenRCWrite(t, host, "var/lib/syswarden/ui/data.json", "{}\n", 0600)
			case "tls-data":
				nativeOpenRCWrite(t, host, "etc/syswarden/tls/server.key", "private\n", 0600)
			case "list-data":
				nativeOpenRCWrite(t, host, "etc/syswarden/lists/operator.list", "192.0.2.1\n", 0600)
			case "hidden-state":
				nativeOpenRCWrite(t, host, "var/lib/syswarden/.journal", "pending\n", 0600)
			case "foreign-directory":
				if err := os.Mkdir(filepath.Join(ui, "foreign"), 0750); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(ui); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/foreign", ui); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(ui, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "owner", "group":
				if os.Geteuid() != 0 {
					t.Skip("foreign ownership requires an isolated root namespace")
				}
				uid, gid := 0, 0
				if change == "owner" {
					uid = 1
				} else {
					gid = 1
				}
				if err := os.Chown(ui, uid, gid); err != nil {
					t.Fatal(err)
				}
			case "missing-ui":
				if err := os.Remove(ui); err != nil {
					t.Fatal(err)
				}
			case "extra-config-root":
				nativeOpenRCWrite(t, host, "etc/syswarden/.intent", "pending\n", 0600)
			}
			if _, err := observeNativeInactiveOpenRCWith(ctx, host); err == nil {
				t.Fatal("ambiguous historical state accepted")
			}
		})
	}
}

func TestNativeInactiveHistoricalBindsDirectoryIdentityAndHost(t *testing.T) {
	host, original := nativeInactiveHistoricalFixture(t)
	ctx, err := withNativeInactiveHistorical(t.Context(), host.root, original)
	if err != nil {
		t.Fatal(err)
	}
	before, err := observeNativeInactiveOpenRCWith(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	ui := filepath.Join(host.root, "var/lib/syswarden/ui")
	if err := os.Rename(ui, ui+"-held"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ui, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ui, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.Remove(ui + "-held"); err != nil {
		t.Fatal(err)
	}
	after, err := observeNativeInactiveOpenRCWith(ctx, host)
	if err != nil || after == before {
		t.Fatal("replacement empty inode reused original review", err)
	}
	other, _ := nativeInactiveHistoricalFixture(t)
	if _, err := observeNativeInactiveOpenRCWith(ctx, other); err == nil {
		t.Fatal("historical context crossed host roots")
	}
	foreign, err := withNativeInactiveHistorical(t.Context(), other.root, original)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inheritNativeInactiveHistorical(foreign, ctx); err == nil {
		t.Fatal("existing foreign context was overwritten")
	}
	if _, err := withNativeInactiveHistorical(ctx, host.root, nativeActivationBindingPlan{}); err == nil {
		t.Fatal("historical context crossed into ordinary admission")
	}
	if _, err := inheritNativeInactiveHistorical(ctx, t.Context()); err == nil {
		t.Fatal("ordinary revalidation adopted historical context")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := observeNativeInactiveOpenRCWith(cancelled, host); err == nil {
		t.Fatal("cancelled context admitted state")
	}
}
