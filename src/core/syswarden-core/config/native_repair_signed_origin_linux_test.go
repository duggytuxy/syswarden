//go:build linux

package config

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type nativeRepairTestRelease struct {
	record                       nativeRepairDebtArtifact
	archive, manifest, signature []byte
}

func nativeRepairTestTar(t *testing.T, files map[string][]byte, modes map[string]int64) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	w := tar.NewWriter(gz)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		b := files[name]
		h := &tar.Header{Name: "./" + name, Typeflag: tar.TypeReg, Mode: modes[name], Size: int64(len(b))}
		if strings.HasPrefix(name, "usr/local/bin/") {
			h.Typeflag = tar.TypeSymlink
			h.Linkname = string(b)
			h.Size = 0
			b = nil
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func nativeRepairTestReleaseDEB(t *testing.T, name, version string, scripts map[string][]byte, private ed25519.PrivateKey) nativeRepairTestRelease {
	t.Helper()
	rawCLI := []byte(nativeDebtTestHelperBytes)
	cli := nativeDebtDigest(rawCLI)
	rawCore := []byte("inert Core executable fixture")
	core := nativeDebtDigest(rawCore)
	descriptor := []byte(fmt.Sprintf("{\"schema\":\"syswarden-native-activation-v4\",\"architecture\":\"linux-amd64\",\"approval_schema\":\"syswarden-activation-approval-v2\",\"source_contract\":\"syswarden-toml-source-v1\",\"environment\":\"toml-only-reject-modular-environment-v1\",\"cli_sha256\":%q,\"core_sha256\":%q,\"publication_exclusion\":\"config-directory-flock-and-native-debt-v1\",\"native_payload_protocol\":\"source-and-candidate-bound-native-preservation-v1\"}\n", cli, core))
	payload := map[string][]byte{"opt/syswarden/bin/syswarden-cli": rawCLI, "opt/syswarden/bin/syswarden-core": rawCore, nativeRepairDescriptor: descriptor, "usr/lib/syswarden/cron-writer.lock": []byte("syswarden-cron-writer-lock/v1\n"), nativeRepairDPKGPolicy: []byte(strings.Replace(nativeRepairDebtTestPolicy, "@CLI_SHA256@", cli, 1))}
	if _, ok := scripts["postrm"]; ok {
		line, _, _ := strings.Cut(nativeRepairDebtTestPolicy, "\n")
		payload[nativeRepairDPKGPolicy] = []byte(line + "\n")
	}
	modes := map[string]int64{"opt/syswarden/bin/syswarden-cli": 0750, "opt/syswarden/bin/syswarden-core": 0750, nativeRepairDescriptor: 0644, "usr/lib/syswarden/cron-writer.lock": 0600, nativeRepairDPKGPolicy: 0644}
	for _, entry := range []struct {
		path, content string
		mode          int64
	}{{"opt/syswarden/bin/syswarden-tui", "inert TUI", 0750}, {"opt/syswarden/signatures.json", "{}", 0640}, {"usr/local/bin/syswarden", "/opt/syswarden/bin/syswarden-cli", 0777}, {"usr/local/bin/syswarden-tui", "/opt/syswarden/bin/syswarden-tui", 0777}} {
		payload[entry.path] = []byte(entry.content)
		modes[entry.path] = entry.mode
	}
	result := nativeRepairTestRelease{}
	r := &result.record
	r.Version = version
	for _, n := range slices.Sorted(maps.Keys(payload)) {
		member := nativeRepairDebtMember{Path: n, Kind: "file", Mode: modes[n], Size: int64(len(payload[n])), SHA256: nativeDebtDigest(payload[n])}
		if strings.HasPrefix(n, "usr/local/bin/") {
			member.Kind = "symlink"
			member.Target = string(payload[n])
		}
		r.Archive.Members = append(r.Archive.Members, member)
	}
	ctrl := maps.Clone(scripts)
	ctrlMode := map[string]int64{"control": 0644}
	for _, n := range slices.Sorted(maps.Keys(scripts)) {
		ctrlMode[n] = 0755
		r.Archive.Scripts = append(r.Archive.Scripts, nativeRepairDebtScript{n, int64(len(scripts[n])), nativeDebtDigest(scripts[n])})
	}
	clean := version[1:]
	ctrl["control"] = []byte("Package: " + name + "\nVersion: " + clean + "\nArchitecture: amd64\nDescription: Inert fixture\n")
	r.Archive.MetadataSHA256 = nativeDebtDigest(ctrl["control"])
	r.Archive.DependenciesSHA256 = nativeDebtDigest([]byte(`{"depends":"","pre-depends":""}`))
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	appendMember := func(name string, data []byte) {
		fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name+"/", 0, 0, 0, "100644", len(data))
		ar.Write(data)
		if len(data)%2 != 0 {
			ar.WriteByte('\n')
		}
	}
	appendMember("debian-binary", []byte("2.0\n"))
	appendMember("control.tar.gz", nativeRepairTestTar(t, ctrl, ctrlMode))
	appendMember("data.tar.gz", nativeRepairTestTar(t, payload, modes))
	result.archive = ar.Bytes()
	r.Artifact = nativeRepairDebtReleaseArtifact{name, "linux", "amd64", "deb", name + "_" + clean + "_amd64.deb", int64(len(result.archive)), nativeDebtDigest(result.archive)}
	m := nativeRepairReleaseManifest{Schema: "syswarden-update-manifest/v3", KeyID: "test-release", Version: version, NativeTransition: "syswarden-native-dependency-retention/v1"}
	for _, pkg := range []string{"syswarden", "syswarden-base"} {
		for i, format := range []string{"deb", "rpm", "apk"} {
			fname := []string{pkg + "_" + clean + "_amd64.deb", pkg + "-" + clean + "-1.x86_64.rpm", pkg + "_" + clean + "_x86_64.apk"}[i]
			a := nativeRepairDebtReleaseArtifact{pkg, "linux", "amd64", format, fname, 1, nativeDebtDigest([]byte{0})}
			if name == pkg && format == "deb" {
				a = r.Artifact
			}
			m.Artifacts = append(m.Artifacts, a)
		}
	}
	result.manifest = apkDebtTestJSON(t, m)
	sig := ed25519.Sign(private, result.manifest)
	result.signature = []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
	r.ManifestSHA256, r.SignatureSHA256 = nativeDebtDigest(result.manifest), nativeDebtDigest(result.signature)
	return result
}

func TestNativeRepairDebtVerifiesSignedCooperativeUpdateOrigins(t *testing.T) {
	rendered := t.TempDir()
	apkDebtTestWrite(t, rendered, "cli", []byte(nativeDebtTestHelperBytes))
	cmd := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-B", "src/core/syswarden-cli/pkg/system/testdata/render_deb_removal_profile.py")
	cmd.Dir = "../../../.."
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "DEB_PROFILE_TEST_DIR=" + rendered}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("render source scripts: %v: %s", err, output)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roots := []byte(fmt.Sprintf("{\"schema\":\"syswarden-release-trust-roots/v1\",\"keys\":[{\"id\":\"test-release\",\"public_key\":%q}]}\n", base64.StdEncoding.EncodeToString(pub)))
	for _, name := range []string{"syswarden", "syswarden-base"} {
		scripts := map[string][]byte{}
		for _, phase := range []string{"preinst", "postinst", "prerm"} {
			raw, err := os.ReadFile(filepath.Join(rendered, "local", name, phase+".sh")) // #nosec G304 -- Generated, inert test scripts in the test-owned directory.
			if err != nil {
				t.Fatal(err)
			}
			scripts[phase] = raw
		}
		target := nativeRepairTestReleaseDEB(t, name, "v5.00.1", scripts, priv)
		for _, legacy := range []bool{false, true} {
			oldScripts := maps.Clone(scripts)
			contract := nativeRepairThreePhaseContract
			if legacy {
				contract = nativeRepairFourPhaseContract
				oldScripts["postrm"] = []byte("#!/bin/sh\nexit 0\n")
			}
			source := nativeRepairTestReleaseDEB(t, name, "v5.00.0", oldScripts, priv)
			for _, change := range []string{"intact", "foreign-key", "wrong-archive", "wrong-signature", "missing-manifest", "relabeled-profile", "missing-phase", "changed-script", "claimed-policy", "swapped-bundles", "foreign-file"} {
				t.Run(name+"/"+contract+"/"+change, func(t *testing.T) {
					updates := filepath.Join(t.TempDir(), "updates")
					if err := os.Mkdir(updates, 0700); err != nil {
						t.Fatal(err)
					}
					old, newRelease := source, target
					if change == "changed-script" {
						old.record.Archive.Scripts = slices.Clone(old.record.Archive.Scripts)
						old.record.Archive.Scripts[0].SHA256 = nativeDebtDigest([]byte("foreign"))
					}
					if change == "claimed-policy" {
						newRelease.record.Archive.Members = slices.Clone(newRelease.record.Archive.Members)
						newRelease.record.Archive.Members[0].SHA256 = nativeDebtDigest([]byte("foreign policy"))
					}
					claim := contract
					if change == "relabeled-profile" {
						if legacy {
							claim = nativeRepairThreePhaseContract
						} else {
							claim = nativeRepairFourPhaseContract
						}
					}
					prepared := nativeRepairDebtPublicPreparation{Schema: "syswarden-native-update-preparation/v1", Mode: "inactive", PackageName: name, Format: "deb", SourceContract: claim, Source: old.record, Candidate: newRelease.record, Original: json.RawMessage(`{"preserved":true}`), RuntimeActivationPending: true}
					raw := apkDebtTestJSON(t, prepared)
					prepSum := nativeDebtDigest(raw)
					prep := filepath.Join(updates, "preparation-"+prepSum)
					if err := os.Mkdir(prep, 0700); err != nil {
						t.Fatal(err)
					}
					apkDebtTestWrite(t, prep, "plan.json", raw)
					for _, item := range []struct {
						role string
						r    nativeRepairTestRelease
					}{{"source", old}, {"candidate", newRelease}} {
						dir := filepath.Join(prep, item.role)
						if err := os.Mkdir(dir, 0700); err != nil {
							t.Fatal(err)
						}
						r := item.r
						if change == "swapped-bundles" && item.role == "source" {
							r = newRelease
						}
						apkDebtTestWrite(t, dir, r.record.Artifact.Filename, r.archive)
						if change != "missing-manifest" || item.role != "source" {
							apkDebtTestWrite(t, dir, nativeRepairManifestName, r.manifest)
						}
						apkDebtTestWrite(t, dir, nativeRepairManifestName+".sig", r.signature)
						if item.role == "candidate" && change == "foreign-file" {
							apkDebtTestWrite(t, dir, "unknown", []byte("retained"))
						}
						if item.role == "source" && change == "wrong-signature" {
							apkDebtTestWrite(t, dir, nativeRepairManifestName+".sig", newRelease.signature)
						}
						if item.role == "source" && change == "wrong-archive" {
							apkDebtTestWrite(t, dir, r.record.Artifact.Filename, newRelease.archive)
						}
					}
					cli := nativeDebtDigest([]byte(nativeDebtTestHelperBytes))
					exec := nativeDebtExecution{Schema: "syswarden-native-update-execution/v1", PreparationSHA256: prepSum, Mode: prepared.Mode, PackageName: name, Format: "deb", SourceContract: claim, Original: prepared.Original, SourceArtifactSHA256: old.record.Artifact.SHA256, CandidateArtifactSHA256: newRelease.record.Artifact.SHA256, CandidateCLISHA256: cli, RuntimeActivationPending: true}
					_, dir := nativeDebtExecutionFixture(t, updates, exec, true, true)
					if change == "missing-phase" {
						nativeDebtMutateHandoff(t, dir, change)
					}
					closed, err := os.ReadFile(filepath.Join(dir, "terminal-closed.json")) // #nosec G304 -- Fixed test closure.
					if err != nil {
						t.Fatal(err)
					}
					repair := newNativeRepairDebtFixture(t, false).plan.Source
					repair.PackageName = name
					nativeRepairDebtTestPostInvoke(&repair)
					repair.Origin = nativeRepairDebtOrigin{"syswarden-native-repair-update-origin/v1", strings.TrimPrefix(filepath.Base(dir), "execution-"), prepSum, nativeDebtDigest(closed), newRelease.record}
					keys := roots
					if change == "foreign-key" {
						keys = nativeRepairReleaseRoots
					}
					err = verifyNativeRepairDebtOriginWithRoots(t.Context(), updates, repair, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()), keys, "")
					if (err == nil) != (change == "intact") {
						t.Fatal("incorrect signed cooperative repair admission", err)
					}
				})
			}
		}
	}
}

func TestNativeRepairEmbeddedReleaseRootMatchesUpdater(t *testing.T) {
	raw, err := os.ReadFile("../../syswarden-cli/pkg/system/release_trust_roots.json")
	if err != nil || !bytes.Equal(raw, nativeRepairReleaseRoots) {
		t.Fatal("repair and updater release roots differ", err)
	}
}
