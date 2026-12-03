//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" // #nosec G505 -- Test native checksum, not release authentication.
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestAPKHistoricalInstalledScriptsRejectNativeChecksumAliases(t *testing.T) {
	sum := sha1.Sum([]byte("native identity")) // #nosec G401 -- SHA-1 reproduces the APK native checksum format for synthetic fixtures; it is not an authentication or trust decision.
	checksum := "Q1" + base64.StdEncoding.EncodeToString(sum[:])
	selected := apkLauncherRegistration{name: "syswarden", version: "4.10.4", checksum: checksum}
	script := []byte("#!/bin/sh\nexit 0\n")
	sources := []nativeUpdateScript{{".pre-upgrade", int64(len(script)), apkTransitionDigest(script)}}
	for _, change := range []string{"none", "canonical-hex", "noncanonical-hex", "sha256-alias", "base64-long-alias", "native-suffix", "dual-encoding", "missing", "duplicate", "checksum-alias", "other-display-name", "changed-bytes", "unknown-action", "wrong-owner", "wrong-named-owner", "hidden-pax", "symlink", "trailing", "missing-end", "trailing-zero"} {
		t.Run(change, func(t *testing.T) {
			var raw bytes.Buffer
			writer := tar.NewWriter(&raw)
			add := func(name string, body []byte, uid int, kind byte) {
				t.Helper()
				h := &tar.Header{Name: name, Mode: 0755, Uid: uid, Typeflag: kind, Size: int64(len(body))}
				if change == "wrong-named-owner" {
					h.Uname = "nobody"
				}
				if change == "hidden-pax" {
					h.PAXRecords = map[string]string{"custom.comment": "extension"}
				}
				if kind == tar.TypeSymlink {
					h.Size = 0
					h.Linkname = "/foreign"
				}
				if err := writer.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
				if kind != tar.TypeSymlink {
					if _, err := writer.Write(body); err != nil {
						t.Fatal(err)
					}
				}
			}
			name := "syswarden-4.10.4." + checksum + ".pre-upgrade"
			body := script
			uid := 0
			kind := byte(tar.TypeReg)
			switch change {
			case "canonical-hex", "noncanonical-hex":
				field := hex.EncodeToString(sum[:])
				if change == "noncanonical-hex" {
					field = strings.ToUpper(field)
				}
				name = "syswarden-4.10.4.X1" + field + ".pre-upgrade"
			case "other-display-name":
				name = "foreign-1." + checksum + ".pre-upgrade"
			case "changed-bytes":
				body = bytes.ReplaceAll(script, []byte("0"), []byte("1"))
			case "unknown-action":
				name = "syswarden-4.10.4." + checksum + ".trigger"
			case "wrong-owner":
				uid = 1
			case "symlink":
				kind = tar.TypeSymlink
			}
			if change != "missing" {
				add(name, body, uid, kind)
			}
			if change == "duplicate" {
				add(name, body, uid, kind)
			}
			if change == "checksum-alias" {
				add("foreign-2.X1"+hex.EncodeToString(sum[:])+".pre-upgrade", body, uid, kind)
			}
			switch change {
			case "dual-encoding":
				add("syswarden-4.10.4.X1"+hex.EncodeToString(sum[:])+".pre-upgrade", body, uid, kind)
			case "native-suffix":
				add("other-1."+checksum+"suffix.pre-upgrade", body, uid, kind)
			case "sha256-alias":
				add("other-1.X2"+hex.EncodeToString(sum[:])+strings.Repeat("a", 24)+".pre-upgrade", body, uid, kind)
			case "base64-long-alias":
				extended := append(slices.Clone(sum[:]), make([]byte, 12)...)
				add("other-1.Q2"+base64.StdEncoding.EncodeToString(extended)+".pre-upgrade", body, uid, kind)
			}
			add("unrelated-1.Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=.post-install", []byte("admin"), 0, tar.TypeReg)
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if change == "trailing" {
				raw.WriteString("foreign")
			}
			if change == "missing-end" {
				raw.Truncate(raw.Len() - 512)
			}
			if change == "trailing-zero" {
				raw.WriteByte(0)
			}
			before := bytes.Clone(raw.Bytes())
			err := attestAPKHistoricalInstalledScripts(raw.Bytes(), selected, sources)
			if (err == nil) != (change == "none" || change == "canonical-hex") {
				t.Fatalf("unexpected result %v", err)
			}
			if !bytes.Equal(before, raw.Bytes()) {
				t.Fatal("read-only script inspection changed input")
			}
		})
	}
}

func TestAPKHistoricalSourceProofCannotInventPublication(t *testing.T) {
	sum := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	source := &apkHistoricalSourceRecord{Contract: apkHistoricalSourceContract, Source: nativeUpdateArtifactRecord{Version: "v4.10.4", Artifact: updateArtifact{OS: "linux", Architecture: "amd64", Format: packageFormatAPK, Filename: "syswarden_4.10.4_x86_64.apk", Size: 1, SHA256: sum}, ManifestSHA256: sum, SignatureSHA256: sum, Archive: nativeUpdateArchive{MetadataSHA256: apkHistoricalMetadataSHA256, DependenciesSHA256: sum, Scripts: apkHistoricalSourceScripts(), Members: []nativeUpdateMember{{Path: qualificationPackageCLIPath, SHA256: sum}, {Path: nativeActivationCorePath, SHA256: other}}}}, APKChecksum: "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", RegistrationSHA256: sum, PayloadSHA256: sum, ScriptsSHA256: sum}
	original := nativeActivationBindingPlan{PackageName: "syswarden", InstalledVersion: "v4.10.4", Installed: nativeActivationRuntimeSnapshot{CLI: nativeActivationRuntimeFile{SHA256: sum}, Core: nativeActivationRuntimeFile{SHA256: other}}, HistoricalSource: source}
	if !source.valid(original) {
		t.Fatal("complete separate source proof refused")
	}
	for _, change := range []string{"absent", "publication", "wrong-version", "wrong-package", "missing-signature", "changed-cli", "script-drift", "descriptor", "lock"} {
		t.Run(change, func(t *testing.T) {
			copy := *source
			copy.Source.Archive.Members = append([]nativeUpdateMember(nil), source.Source.Archive.Members...)
			copy.Source.Archive.Scripts = append([]nativeUpdateScript(nil), source.Source.Archive.Scripts...)
			plan := original
			switch change {
			case "absent":
				if (*apkHistoricalSourceRecord)(nil).valid(plan) {
					t.Fatal("absent proof accepted")
				}
				return
			case "publication":
				plan.SourcePublicationSHA256 = sum
			case "wrong-version":
				plan.InstalledVersion = "v4.10.3"
			case "wrong-package":
				plan.PackageName = "syswarden-base"
			case "missing-signature":
				copy.Source.SignatureSHA256 = ""
			case "changed-cli":
				plan.Installed.CLI.SHA256 = other
			case "script-drift":
				copy.Source.Archive.Scripts[0].SHA256 = other
			case "descriptor":
				copy.Source.Archive.Members = append(copy.Source.Archive.Members, nativeUpdateMember{Path: nativeActivationDescriptorPath})
			case "lock":
				copy.Source.Archive.Members = append(copy.Source.Archive.Members, nativeUpdateMember{Path: nativeCronWriterPath})
			}
			if copy.valid(plan) {
				t.Fatal("unsupported historical authority accepted")
			}
		})
	}
	// Serialization does not depend on ephemeral decoded archive buffers.
	raw, err := apkExecutionJSON(source)
	if err != nil {
		t.Fatal(err)
	}
	var decoded apkHistoricalSourceRecord
	if err := decodeAPKTransitionJSON(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	source.Source.Archive.contents = map[string][]byte{".PKGINFO": []byte("retained parse")}
	if !sameAPKHistoricalSource(source, &decoded) {
		t.Fatal("ephemeral decoder state entered review identity")
	}
}

func TestAPKHistoricalSourceContextDoesNotGrantAmbientAuthority(t *testing.T) {
	plan := nativeActivationBindingPlan{HistoricalSource: &apkHistoricalSourceRecord{Contract: apkHistoricalSourceContract}}
	for _, ctx := range []context.Context{nil, t.Context(), context.WithValue(t.Context(), apkHistoricalSourceKey{}, &apkHistoricalSourceAuthority{closed: true})} {
		if _, err := apkHistoricalSourceFromContext(ctx, plan); err == nil {
			t.Fatal("missing live source capability accepted")
		}
	}
}

// The opt-in archive oracle reads an explicitly supplied public release asset.
// It does not install it, execute a hook or weaken production authentication.
func TestAPKHistoricalPublicArchiveContract(t *testing.T) {
	name := os.Getenv("SYSWARDEN_TEST_HISTORICAL_APK_ARCHIVE")
	if name == "" {
		t.Skip("requires an explicit immutable public APK test asset")
	}
	if !filepath.IsAbs(name) {
		t.Fatal("test APK must be an absolute path")
	}
	file, err := os.Open(name) // #nosec G304 G703 -- Read-only access to the explicitly selected absolute public APK fixture; archive validation is the test subject.
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	inventory := newNativeUpdateInventory()
	if err := readAPKHistoricalSourceArchive(t.Context(), file, inventory); err != nil {
		t.Fatal(err)
	}
	archive, err := inventory.finish()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(archive.Scripts, apkHistoricalSourceScripts()) || archive.identity.name != "syswarden" || archive.identity.version != "4.10.4" {
		t.Fatal("actual public source contract is incomplete")
	}
	if _, found := nativeUpdateArchiveMember(archive, nativeActivationDescriptorPath); found {
		t.Fatal("public source descriptor fabricated")
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || before.Size() != after.Size() {
		t.Fatal("public source changed during read", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := readAPKHistoricalSourceArchive(cancelled, file, newNativeUpdateInventory()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled public source read continued", err)
	}
}

func TestAPKHistoricalScriptRegistrySelection(t *testing.T) {
	plain := make([]byte, 1024)
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	zipped := buffer.Bytes()
	checksumError := slices.Clone(zipped)
	checksumError[len(checksumError)-8] ^= 0x80
	const preferred = "lib/apk/db/scripts.tar"
	const backup = preferred + ".gz"
	absent := errAPKLauncherLeafAbsent
	for _, tc := range []struct {
		name, version string
		first, last   error
		compressed    []byte
		limit         int64
		wantCalls     []string
		ok            bool
	}{
		{"old plain", "2.14.4-r1", nil, nil, nil, 1024, []string{preferred}, true},
		{"v3 prefers plain", "3.0.8-r0", nil, nil, checksumError, 1024, []string{preferred}, true},
		{"v3 compressed", "3.0.8-r0", absent, absent, zipped, 1024, []string{preferred, backup, preferred}, true},
		{"v3 without revision", "3.0.8", absent, absent, zipped, 1024, []string{preferred, backup, preferred}, true},
		{"missing apk-tools", "", absent, absent, zipped, 1024, []string{preferred}, false},
		{"old apk-tools", "2.14.4-r1", absent, absent, zipped, 1024, []string{preferred}, false},
		{"malformed version", "3.other", absent, absent, zipped, 1024, []string{preferred}, false},
		{"unsafe preferred", "3.0.8-r0", os.ErrPermission, absent, zipped, 1024, []string{preferred}, false},
		{"changed after lookup", "3.0.8-r0", os.ErrNotExist, absent, zipped, 1024, []string{preferred}, false},
		{"failed to release custody", "3.0.8-r0", errors.Join(absent, os.ErrPermission), absent, zipped, 1024, []string{preferred}, false},
		{"preferred appeared", "3.0.8-r0", absent, nil, zipped, 1024, []string{preferred, backup, preferred}, false},
		{"changed custody", "3.0.8-r0", absent, os.ErrPermission, zipped, 1024, []string{preferred, backup, preferred}, false},
		{"plain limit", "3.0.8-r0", nil, nil, nil, 1023, []string{preferred}, false},
		{"stored gzip limit", "3.0.8-r0", absent, absent, zipped, 4, []string{preferred, backup}, false},
		{"expanded limit", "3.0.8-r0", absent, absent, zipped, 1023, []string{preferred, backup}, false},
		{"CRC", "3.0.8-r0", absent, absent, checksumError, 1024, []string{preferred, backup}, false},
		{"truncated footer", "3.0.8-r0", absent, absent, zipped[:len(zipped)-1], 1024, []string{preferred, backup}, false},
		{"second stream", "3.0.8-r0", absent, absent, slices.Concat(zipped, zipped), 1024, []string{preferred, backup}, false},
		{"trailing zero", "3.0.8-r0", absent, absent, append(slices.Clone(zipped), 0), 1024, []string{preferred, backup}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			read := func(name string) ([]byte, error) {
				calls = append(calls, name)
				switch {
				case name == backup:
					return tc.compressed, nil
				case len(calls) == 1:
					return plain, tc.first
				default:
					return plain, tc.last
				}
			}
			content, digest, err := readAPKScriptRegistry(tc.version, tc.limit, read)
			if (err == nil) != tc.ok || !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("unexpected lookup sequence %v or result %v", calls, err)
			}
			if !tc.ok {
				if content != nil || digest != "" {
					t.Fatal("failed registry supplied evidence")
				}
				return
			}
			stored := plain
			if tc.first == absent {
				stored = tc.compressed
			}
			if !bytes.Equal(content, plain) || digest != apkTransitionDigest(stored) {
				t.Fatal("regenerated bytes replaced original archive evidence")
			}
		})
	}
}

func TestAPKHistoricalScriptRegistryRequiresProtectedNames(t *testing.T) {
	for _, change := range []string{"valid", "missing parent", "writable parent", "plain symlink", "dangling plain symlink", "gzip alias", "gzip mode", "gzip hard link"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			db := filepath.Join(dir, "lib", "apk", "db")
			if err := os.MkdirAll(db, 0700); err != nil {
				t.Fatal(err)
			}
			gz := filepath.Join(db, "scripts.tar.gz")
			var data bytes.Buffer
			z := gzip.NewWriter(&data)
			if _, err := z.Write(make([]byte, 1024)); err != nil {
				t.Fatal(err)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(gz, data.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			// Set the native public registry mode explicitly even with an owner-only umask.
			if err := os.Chmod(gz, 0644); err != nil { // #nosec G302 -- Synthetic public registry inside the private test root.
				t.Fatal(err)
			}
			var err error
			switch change {
			case "missing parent":
				err = os.Rename(db, db+".old")
			case "writable parent":
				err = os.Chmod(db, 0720) // #nosec G302 -- Exercise rejection of a group-writable parent inside the private test root.
			case "plain symlink":
				err = os.Symlink("scripts.tar.gz", filepath.Join(db, "scripts.tar"))
			case "dangling plain symlink":
				err = os.Symlink("missing.tar", filepath.Join(db, "scripts.tar"))
			case "gzip alias":
				if err = os.Rename(gz, gz+".old"); err == nil {
					err = os.Symlink("scripts.tar.gz.old", gz)
				}
			case "gzip mode":
				err = os.Chmod(gz, 0600)
			case "gzip hard link":
				err = os.Link(gz, gz+".alias")
			}
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			_, digest, err := readAPKLiveScriptRegistry(t.Context(), root, "3.0.8-r0")
			if change == "valid" {
				if err != nil || digest != apkTransitionDigest(data.Bytes()) {
					t.Fatal("original compressed file was not accepted", err)
				}
			} else if err == nil {
				t.Fatal("unsafe registry name supplied historical evidence")
			}
		})
	}
}
