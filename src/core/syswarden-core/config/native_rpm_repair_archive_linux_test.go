//go:build linux

package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRPMRescueRepairArchiveRequiresBoundLocation(t *testing.T) {
	uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
	for _, state := range []string{"ordinary", "hidden-execution", "missing-execution", "wrong-archive", "duplicate-archive"} {
		t.Run(state, func(t *testing.T) {
			catalog := filepath.Join(t.TempDir(), "catalog")
			if err := os.Mkdir(catalog, 0700); err != nil {
				t.Fatal(err)
			}
			raw := []byte("{}\n")
			if state != "ordinary" && state != "hidden-execution" {
				raw = []byte(`{"rpm_repair_authority_sha256":"` + strings.Repeat("a", 64) + `","package_name":"syswarden-base"}` + "\n")
			}
			prep := filepath.Join(catalog, "preparation-"+nativeDebtDigest(raw))
			if err := os.Mkdir(prep, 0700); err != nil {
				t.Fatal(err)
			}
			apkDebtTestWrite(t, prep, "plan.json", raw)
			for _, name := range []string{"source", "candidate"} {
				if err := os.Mkdir(filepath.Join(prep, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			id := strings.Repeat("b", 64)
			if state == "hidden-execution" || state == "wrong-archive" || state == "duplicate-archive" {
				if err := os.Mkdir(filepath.Join(prep, "execution-"+id), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if state == "duplicate-archive" {
				if err := os.Mkdir(filepath.Join(catalog, "execution-"+id), 0700); err != nil {
					t.Fatal(err)
				}
			}
			err := verifyNativeUpdateDebtAt(t.Context(), catalog, uid, gid)
			if (err == nil) != (state == "ordinary") {
				t.Fatalf("unexpected custody result for %s: %v", state, err)
			}
		})
	}
}

func TestRPMRescueRepairArchiveVerifiesRetainedSignedBytes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roots := apkDebtTestJSON(t, releaseTrustRootSet{"syswarden-release-trust-roots/v1", []releaseTrustRoot{{"test-release", base64.StdEncoding.EncodeToString(pub)}}})
	archive := []byte("synthetic signed RPM content")
	a := nativeRepairDebtReleaseArtifact{"syswarden-base", "linux", "amd64", "rpm", "syswarden-base-5.00.1-1.x86_64.rpm", int64(len(archive)), nativeDebtDigest(archive)}
	var inventory [6]nativeRepairDebtReleaseArtifact
	for i, name := range []string{"syswarden", "syswarden-base"} {
		for j, format := range []string{"deb", "rpm", "apk"} {
			filenames := []string{name + "_5.00.1_amd64.deb", name + "-5.00.1-1.x86_64.rpm", name + "_5.00.1_x86_64.apk"}
			inventory[3*i+j] = nativeRepairDebtReleaseArtifact{name, "linux", "amd64", format, filenames[j], 1, nativeDebtDigest([]byte{0})}
		}
	}
	inventory[4] = a
	manifest := apkDebtTestJSON(t, nativeRepairReleaseManifest{"syswarden-update-manifest/v3", "test-release", "v5.00.1", "syswarden-native-dependency-retention/v1", inventory[:]})
	sig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest)) + "\n")
	auth := rpmDebtArtifact{"v5.00.1", a, nativeDebtDigest(manifest), nativeDebtDigest(sig)}
	prep := t.TempDir()
	path := filepath.Join(prep, "source")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := os.OpenRoot(prep)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
	for _, state := range []string{"exact", "changed-rpm", "changed-manifest", "changed-signature", "unexpected-child", "wrong-manifest-key"} {
		t.Run(state, func(t *testing.T) {
			apkDebtTestWrite(t, path, a.Filename, archive)
			apkDebtTestWrite(t, path, nativeRepairManifestName, manifest)
			apkDebtTestWrite(t, path, nativeRepairManifestName+".sig", sig)
			currentRoots := roots
			switch state {
			case "changed-rpm":
				apkDebtTestWrite(t, path, a.Filename, append([]byte("X"), archive[1:]...))
			case "changed-manifest":
				apkDebtTestWrite(t, path, nativeRepairManifestName, append([]byte(" "), manifest...))
			case "changed-signature":
				apkDebtTestWrite(t, path, nativeRepairManifestName+".sig", []byte("changed"))
			case "unexpected-child":
				apkDebtTestWrite(t, path, "unexpected", []byte("foreign"))
				defer func() {
					if err := os.Remove(filepath.Join(path, "unexpected")); err != nil && !errors.Is(err, os.ErrNotExist) {
						t.Error(err)
					}
				}()
			case "wrong-manifest-key":
				currentRoots = apkDebtTestJSON(t, releaseTrustRootSet{"syswarden-release-trust-roots/v1", []releaseTrustRoot{{"different-key", base64.StdEncoding.EncodeToString(pub)}}})
			}
			err := verifyRPMRepairBundle(t.Context(), parent, "source", auth, uid, gid, currentRoots)
			if (err == nil) != (state == "exact") {
				t.Fatalf("unexpected signed bundle result: %v", err)
			}
		})
	}
}
