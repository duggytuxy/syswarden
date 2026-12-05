//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestNativeUpdateImmutableInventoryRejectsForeignEffects(t *testing.T) {
	for _, test := range []struct {
		name   string
		header tar.Header
	}{
		{"administrator-config", tar.Header{Name: "etc/ssh/sshd_config", Mode: 0600, Size: 1, Typeflag: tar.TypeReg}},
		{"conffile", tar.Header{Name: "etc/syswarden/config/config.toml", Mode: 0600, Size: 1, Typeflag: tar.TypeReg}},
		{"device", tar.Header{Name: qualificationPackageCLIPath, Mode: 0750, Size: 1, Typeflag: tar.TypeChar}},
		{"hardlink", tar.Header{Name: qualificationPackageCLIPath, Mode: 0750, Typeflag: tar.TypeLink, Linkname: nativeActivationCorePath}},
		{"foreign-owner", tar.Header{Name: qualificationPackageCLIPath, Mode: 0750, Size: 1, Typeflag: tar.TypeReg, Uid: 1}},
		{"writable", tar.Header{Name: qualificationPackageCLIPath, Mode: 0770, Size: 1, Typeflag: tar.TypeReg}},
		{"extended-metadata", tar.Header{Name: qualificationPackageCLIPath, Mode: 0750, Size: 1, Typeflag: tar.TypeReg, PAXRecords: map[string]string{"SCHILY.xattr.security.capability": "opaque"}}},
		{"redirected-launcher", tar.Header{Name: "usr/local/bin/syswarden", Mode: 0777, Typeflag: tar.TypeSymlink, Linkname: "/administrator/tool"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			inventory := newNativeUpdateInventory()
			inventory.result.identity.name = compatibilityNativePackageName
			if _, err := inventory.tarMember("apk-data", test.header.Name, &test.header); err == nil {
				t.Fatal("foreign payload effect accepted")
			}
		})
	}
	inventory := newNativeUpdateInventory()
	inventory.result.identity.name = compatibilityNativePackageName
	header := &tar.Header{Name: qualificationPackageCLIPath, Mode: 0750, Size: 1, Typeflag: tar.TypeReg}
	if sink, err := inventory.tarMember("apk-data", header.Name, header); err != nil {
		t.Fatal(err)
	} else {
		_, _ = sink.Write([]byte("x"))
	}
	if _, err := inventory.tarMember("apk-data", header.Name, header); err == nil {
		t.Fatal("duplicate payload member accepted")
	}
}

func TestNativeUpdateInventoryIncludesExactLauncherAndEveryRuntime(t *testing.T) {
	inventory := newNativeUpdateInventory()
	inventory.result.identity.name = compatibilityNativePackageName
	for _, name := range []string{qualificationPackageCLIPath, nativeActivationCorePath, "opt/syswarden/bin/syswarden-tui", "opt/syswarden/signatures.json"} {
		mode := int64(0750)
		if strings.HasSuffix(name, ".json") {
			mode = 0640
		}
		sink, err := inventory.tarMember("apk-data", name, &tar.Header{Name: name, Mode: mode, Size: 3, Typeflag: tar.TypeReg})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = sink.Write([]byte("one"))
	}
	for name, target := range map[string]string{"usr/local/bin/syswarden": "/opt/syswarden/bin/syswarden-cli", "usr/local/bin/syswarden-tui": "/opt/syswarden/bin/syswarden-tui"} {
		if _, err := inventory.tarMember("apk-data", name, &tar.Header{Name: name, Mode: 0777, Typeflag: tar.TypeSymlink, Linkname: target}); err != nil {
			t.Fatal(err)
		}
	}
	result, err := inventory.finish()
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Members) != 6 {
		t.Fatal("complete payload was not retained")
	}
	for _, member := range result.Members {
		want := apkTransitionDigest([]byte("one"))
		if member.Kind == "symlink" {
			want = apkTransitionDigest([]byte(member.Target))
		}
		if member.SHA256 != want {
			t.Fatal("payload digest does not cover actual bytes")
		}
	}
	delete(inventory.seen, nativeActivationCorePath)
	if _, err := inventory.finish(); err == nil {
		t.Fatal("missing core accepted")
	}
}

func nativeUpdateHistoricalDEBScriptsFixture() []nativeUpdateScript {
	return []nativeUpdateScript{
		{"preinst", 103870, "463435701de5eeb7a12e552b32bc5b57b7d9ea324a2c2a51201ecb53eb84f5ff"},
		{"postinst", 91749, "0cc5f313a9c90aa53a79877bf5a13e5cabd5c962c6780e60d3399152e5434579"},
		{"prerm", 76470, "bb6f2bd67724c75febf64a28ff18689a864c45fee401a1305adee4947112a000"},
		{"postrm", 101567, "5bcba64141a9166f1858cd402b6559f1695a9466bea7f65a4f68ae686bd3f9ae"},
	}
}

func TestNativeHistoricalDEBPairRequiresPublishedArchiveForV2(t *testing.T) {
	plan := nativeUpdatePairFixture()
	plan.PackageName = "syswarden"
	plan.Source.Version = "v4.10.4"
	plan.Source.Artifact.SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
	plan.Source.Archive.descriptor.descriptor.NativePayloadProtocol = ""
	plan.Source.Archive.Scripts = nativeUpdateHistoricalDEBScriptsFixture()

	for _, schema := range []string{nativeUpdatePreparationV1, nativeUpdatePreparationV2} {
		plan.Schema = schema
		if err := validateNativeUpdatePair(plan); err != nil {
			t.Fatalf("valid historical DEB pair with schema %q: %v", schema, err)
		}
		if plan.SourceContract != "historical-4.10.4-deb-noop-upgrade-v1" {
			t.Fatalf("unexpected contract derived from historical scripts: %q", plan.SourceContract)
		}
		if nativeObservationInputsForUpdate(plan).canonicalSystemdRelations != (schema == nativeUpdatePreparationV2) {
			t.Fatalf("unexpected systemd witness for preparation %q", schema)
		}
	}

	plan.Source.Artifact.SHA256 = strings.Repeat("1", 64)
	err := validateNativeUpdatePair(plan)
	if err == nil || err.Error() != "native update preparation v2 requires the authenticated historical Debian source" {
		t.Fatalf("historical scripts with a different archive digest reached the wrong decision: %v", err)
	}
}

func TestNativeUpdateHistoricalSourceRequiresExactAuthenticatedRemovalTuple(t *testing.T) {
	cases := []struct {
		format, contract string
		scripts          []nativeUpdateScript
	}{
		{packageFormatDEB, "historical-4.10.4-deb-noop-upgrade-v1", nativeUpdateHistoricalDEBScriptsFixture()},
		{packageFormatRPM, "historical-4.10.4-rpm-manager-refresh-v1", []nativeUpdateScript{{"preinst", 103869, "4735fc1aced2342f40474a10a7fd279616a83ec8e9d8460c299c4362bda3483c"}, {"postinst", 91748, "405fe25336e0ee2a41cf0ba57c305d0caec28bb9bb4300c856bf47e630d1969c"}, {"prerm", 76469, "0be90bd409c39e7059fb0b87009381dce40150d43b06a2a3986b131761910eea"}, {"postrm", 101566, "29de482f8b652f2dae955602c0bc255a51091b8889a2b403abdb9c5811b14f4c"}}},
	}
	for _, test := range cases {
		t.Run(test.format, func(t *testing.T) {
			got, err := nativeUpdateHistoricalSource(test.format, "v4.10.4", "syswarden", test.scripts)
			if err != nil || got != test.contract {
				t.Fatal(got, err)
			}
			for _, kind := range []string{"changed-bytes", "changed-length", "missing-script", "wrong-version", "other-name"} {
				scripts := append([]nativeUpdateScript(nil), test.scripts...)
				version, name := "v4.10.4", "syswarden"
				switch kind {
				case "changed-bytes":
					scripts[0].SHA256 = strings.Repeat("0", 64)
				case "changed-length":
					scripts[1].Size++
				case "missing-script":
					scripts = scripts[:1]
				case "wrong-version":
					version = "v4.10.3"
				case "other-name":
					name = "syswarden-base"
				}
				if _, err := nativeUpdateHistoricalSource(test.format, version, name, scripts); err == nil {
					t.Fatal(kind, "adopted unknown historical authority")
				}
			}
		})
	}
}

// Local native qualification can supply the authenticated public v4.10.4
// artifacts. The suite never downloads them or depends on private lab paths.
func TestNativeUpdateAuthenticatedPublicSourceArchive(t *testing.T) {
	root := os.Getenv("SYSWARDEN_TEST_PUBLIC_NATIVE_SOURCE")
	if root == "" {
		t.Skip("public signed source artifacts are not supplied")
	}
	directory, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := directory.Close(); err != nil {
			t.Error(err)
		}
	}()
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := directory.ReadFile(updateManifestAssetName)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := directory.ReadFile(updateManifestSignatureAssetName)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := verifySignedManifest(raw, signature, "v4.10.4", keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range manifest.Artifacts {
		if artifact.Format == packageFormatAPK {
			continue
		}
		file, err := directory.Open(artifact.Filename)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(file)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(raw)) != artifact.Size || apkTransitionDigest(raw) != artifact.SHA256 {
			t.Fatal("source archive disagrees with production signed manifest")
		}
		if artifact.Format == packageFormatRPM && os.Getenv("SYSWARDEN_TEST_PUBLIC_NATIVE_RPM") != "1" {
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			continue
		} // RPM conversion is an explicit read-only native-tool fixture, not installation.
		result, err := readNativeUpdateArchive(t.Context(), packageTarget{format: artifact.Format}, file)
		if closeErr := file.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		contract, err := nativeUpdateHistoricalSource(artifact.Format, "v4.10.4", "syswarden", result.Scripts)
		if err != nil {
			t.Fatal(err)
		}
		plan := nativeUpdatePreparation{Schema: nativeUpdatePreparationV2, SourceContract: contract, Format: artifact.Format, PackageName: "syswarden",
			Source: nativeUpdateArtifactRecord{Version: "v4.10.4", Artifact: artifact, Archive: result}}
		if nativeObservationInputsForUpdate(&plan).canonicalSystemdRelations != (artifact.Format == packageFormatDEB) {
			t.Fatal("unexpected systemd observation representation for authenticated public source")
		}
		if len(result.Members) < 20 {
			t.Fatal("source payload inventory was incomplete")
		}
		if !bytes.Equal(result.contents["prerm"][:9], []byte("#!/bin/sh")) {
			t.Fatal("unexpected source interpreter")
		}
	}
}

// Shared license paths stay unchanged. Only the authenticated native identity
// selects the builder-generated changelog and its parent directory.
func TestNativeUpdateDocNamespaceRequiresExactHeaderIdentity(t *testing.T) {
	for _, name := range []string{compatibilityNativePackageName, baseNativePackageName, "", "unknown", "syswarden-base-extra", "../syswarden"} {
		for _, doc := range []string{compatibilityNativePackageName, baseNativePackageName, "other"} {
			for _, kind := range []string{"directory", "file"} {
				t.Run(name+"/"+doc+"/"+kind, func(t *testing.T) {
					inventory := newNativeUpdateInventory()
					inventory.result.identity.name = name
					path, mode, size := "usr/share/doc/"+doc, int64(0755), int64(0)
					if kind == "file" {
						path, mode, size = path+"/changelog.gz", 0644, 1
					}
					_, err := inventory.member(path, mode, 0, 0, 1, size, kind, "")
					want := validNativeProductPackageName(name) && (name == doc || kind == "directory" && doc == compatibilityNativePackageName)
					if (err == nil) != want {
						t.Fatalf("identity=%q path=%q: %v", name, path, err)
					}
				})
			}
		}
	}
	for _, name := range []string{compatibilityNativePackageName, baseNativePackageName} {
		for _, leaf := range []string{"LICENSE.txt", "GEOIP-DATA-LICENSE.txt"} {
			inventory := newNativeUpdateInventory()
			inventory.result.identity.name = name
			if _, err := inventory.member("usr/share/doc/syswarden/"+leaf, 0644, 0, 0, 1, 1, "file", ""); err != nil {
				t.Fatal("shared license refused", name, leaf, err)
			}
		}
		for _, change := range []string{"owner", "group", "mode", "symlink", "foreign-changelog", "base-license"} {
			inventory := newNativeUpdateInventory()
			inventory.result.identity.name = name
			path, kind, target := "usr/share/doc/"+name+"/changelog.gz", "file", ""
			mode, uid, gid := int64(0644), uint64(0), uint64(0)
			switch change {
			case "owner":
				uid = 1
			case "group":
				gid = 1
			case "mode":
				mode = 0664
			case "symlink":
				kind, target, mode = "symlink", "/administrator/changelog", 0777
			case "foreign-changelog":
				path = "usr/share/doc/other/changelog.gz"
			case "base-license":
				path = "usr/share/doc/syswarden-base/LICENSE.txt"
			}
			if _, err := inventory.member(path, mode, uid, gid, 1, 1, kind, target); err == nil {
				t.Fatal("unsafe or unclassified documentation accepted", name, change)
			}
		}
	}
	for _, name := range []string{"", "unknown"} {
		inventory := newNativeUpdateInventory()
		inventory.result.identity.name = name
		if _, err := inventory.member(".", 0755, 0, 0, 1, 0, "directory", ""); err == nil {
			t.Fatal("unknown identity acquired root-directory admission")
		}
	}
}

// This optional producer/parser check reads both complete generated DEBs and
// reports their exact hashes. It executes no scripts and installs nothing.
// Release signature and publication acceptance remain separate boundaries.
func TestNativeUpdateGeneratedDEBDocIdentity(t *testing.T) {
	directory, hasDirectory := os.LookupEnv("SYSWARDEN_GENERATED_PACKAGE_DIRECTORY")
	version, hasVersion := os.LookupEnv("SYSWARDEN_GENERATED_PACKAGE_VERSION")
	if !hasDirectory && !hasVersion {
		t.Skip("generated native artifacts are not supplied")
	}
	if !hasDirectory || !hasVersion {
		t.Fatal("generated package directory and exact version are required")
	}
	if _, err := parseReleaseVersion(version); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, name := range []string{compatibilityNativePackageName, baseNativePackageName} {
		t.Run(name, func(t *testing.T) {
			target := packageHeaderBoundaryTarget(t, name, packageFormatDEB, version)
			file, err := root.Open(target.filename)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := file.Close(); err != nil {
					t.Error(err)
				}
			}()
			before, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			size, err := qualificationPackageDescriptorSize(file, packageFormatDEB)
			if err != nil {
				t.Fatal(err)
			}
			digest := func() string {
				h := sha256.New()
				n, err := io.Copy(h, io.NewSectionReader(file, 0, size))
				if err != nil || n != size {
					t.Fatal("cannot hash complete generated DEB", err)
				}
				return fmt.Sprintf("%x", h.Sum(nil))
			}
			original := digest()
			if err := attestNativePackageHeader(t.Context(), target, version, file); err != nil {
				t.Fatal(err)
			}
			archive, err := readNativeUpdateArchive(t.Context(), target, file)
			if err != nil {
				t.Fatal(err)
			}
			if archive.identity.name != name {
				t.Fatal("parsed header identity was lost")
			}
			for _, path := range []string{"usr/share/doc/" + name + "/changelog.gz", "usr/share/doc/syswarden/LICENSE.txt", "usr/share/doc/syswarden/GEOIP-DATA-LICENSE.txt"} {
				member, ok := nativeUpdateArchiveMember(archive, path)
				if !ok || member.Kind != "file" || member.Mode != 0644 || member.Size == 0 {
					t.Fatal("generated required documentation missing", path)
				}
			}
			other := baseNativePackageName
			if name == other {
				other = compatibilityNativePackageName
			}
			if _, ok := nativeUpdateArchiveMember(archive, "usr/share/doc/"+other+"/changelog.gz"); ok {
				t.Fatal("mixed changelog namespaces admitted")
			}
			after, err := file.Stat()
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || digest() != original {
				t.Fatal("read-only generated DEB inspection changed input", err)
			}
			t.Logf("complete DEB parser: identity=%s version=%s sha256=%s", name, version, original)
		})
	}
}
