//go:build linux

package system

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeRPMQueryPackageFixture(t *testing.T, name string) (string, []nativeRPMQueryPackageRequest, map[string]ed25519.PublicKey) {
	t.Helper()
	root := nativeRPMQueryFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	requests := []nativeRPMQueryPackageRequest{}
	for index, version := range []string{"v5.00.0", "v5.00.1"} {
		tags := rpmIdentityFixtureTags(name)
		tags[1] = rpmIdentityFixtureString(1001, strings.TrimPrefix(version, "v"))
		wire := rpmIdentityFixture(t, tags)
		manifest := testUpdateManifest(t, version, wire)
		target, err := nativeUpdateTarget(version, packageFormatRPM, name)
		if err != nil {
			t.Fatal(err)
		}
		artifact, err := manifest.artifactFor(target)
		if err != nil {
			t.Fatal(err)
		}
		manifestBytes := testMarshalManifest(t, manifest)
		signature := testSignManifest(private, manifestBytes)
		logical := nativeUpdateRoot + "/fixture/" + []string{"source", "candidate"}[index]
		path := nativeRPMQueryLogical(root, logical)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		for member, data := range map[string][]byte{artifact.Filename: wire, updateManifestAssetName: manifestBytes, updateManifestSignatureAssetName: signature} {
			if err := os.WriteFile(filepath.Join(path, member), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		requests = append(requests, nativeRPMQueryPackageRequest{logical, nativeUpdateArtifactRecord{Version: version, Artifact: artifact, ManifestSHA256: apkTransitionDigest(manifestBytes), SignatureSHA256: apkTransitionDigest(signature)}})
	}
	return root, requests, map[string]ed25519.PublicKey{testReleaseKeyID: public}
}

func TestNativeRPMQueryPackagesUseAuthenticatedReadOnlySnapshot(t *testing.T) {
	for _, name := range []string{"syswarden", "syswarden-base"} {
		t.Run(name, func(t *testing.T) {
			root, requests, keys := nativeRPMQueryPackageFixture(t, name)
			source := holdNativeRPMQueryFixture(t, root)
			if err := source.retainPackages(t.Context(), requests, keys); err != nil {
				t.Fatal(err)
			}
			target := t.TempDir()
			if err := source.copy(t.Context(), target); err != nil {
				t.Fatal(err)
			}
			for index, input := range source.packages {
				flags, err := unix.FcntlInt(source.files[input.Path].Fd(), unix.F_GETFL, 0)
				if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
					t.Fatal("authenticated package descriptor is writable", err)
				}
				fdflags, err := unix.FcntlInt(source.files[input.Path].Fd(), unix.F_GETFD, 0)
				if err != nil || fdflags&unix.FD_CLOEXEC == 0 {
					t.Fatal("live package descriptor can escape through exec", err)
				}
				original, err := os.ReadFile(nativeRPMQueryLogical(root, input.Path))
				if err != nil {
					t.Fatal(err)
				}
				copied := nativeRPMQueryLogical(target, input.Path)
				actual, err := os.ReadFile(copied) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil || !bytes.Equal(original, actual) || apkTransitionDigest(actual) != requests[index].Expected.Artifact.SHA256 {
					t.Fatal("copied package differs from authenticated source", err)
				}
				info, err := os.Stat(copied)
				if err != nil || info.Mode().Perm() != 0400 {
					t.Fatal("native query package copy is not read-only", err)
				}
			}
			wire, err := os.ReadFile(filepath.Join(target, "query-packages.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			var copied []nativeRPMQueryPackageInput
			if err := json.Unmarshal(wire, &copied); err != nil || len(copied) != 2 || copied[0].Role != "source" || copied[1].Role != "candidate" {
				t.Fatal("confined query lost the two authenticated roles", err)
			}
			if err := source.revalidate(t.Context()); err != nil {
				t.Fatal("snapshot changed retained native state", err)
			}
		})
	}
}

func TestNativeRPMQueryPackagesRefuseUnauthenticatedOrAmbiguousInput(t *testing.T) {
	for _, variant := range []string{"invalid-signature", "altered-package", "wrong-header-identity", "hardlink", "symlink", "one-artifact"} {
		t.Run(variant, func(t *testing.T) {
			root, requests, keys := nativeRPMQueryPackageFixture(t, "syswarden-base")
			path := nativeRPMQueryLogical(root, filepath.Join(requests[0].Bundle, requests[0].Expected.Artifact.Filename))
			switch variant {
			case "invalid-signature":
				path = nativeRPMQueryLogical(root, filepath.Join(requests[0].Bundle, updateManifestSignatureAssetName))
				wire, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				wire[0] ^= 1
				if err := os.WriteFile(path, wire, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
				requests[0].Expected.SignatureSHA256 = apkTransitionDigest(wire)
			case "altered-package":
				if err := os.WriteFile(path, []byte("different artifact"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-header-identity":
				// A valid manifest signature over a wrong native identity is not enough.
				public, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys[testReleaseKeyID] = public
				wire := rpmIdentityFixture(t, rpmIdentityFixtureTags("syswarden"))
				manifest := testUpdateManifest(t, requests[0].Expected.Version, wire)
				target, err := nativeUpdateTarget(requests[0].Expected.Version, packageFormatRPM, "syswarden-base")
				if err != nil {
					t.Fatal(err)
				}
				artifact, err := manifest.artifactFor(target)
				if err != nil {
					t.Fatal(err)
				}
				raw := testMarshalManifest(t, manifest)
				sig := testSignManifest(private, raw)
				for name, data := range map[string][]byte{artifact.Filename: wire, updateManifestAssetName: raw, updateManifestSignatureAssetName: sig} {
					if err := os.WriteFile(nativeRPMQueryLogical(root, filepath.Join(requests[0].Bundle, name)), data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				requests[0].Expected = nativeUpdateArtifactRecord{Version: requests[0].Expected.Version, Artifact: artifact, ManifestSHA256: apkTransitionDigest(raw), SignatureSHA256: apkTransitionDigest(sig)}
			case "hardlink":
				if err := os.Link(path, filepath.Join(root, "alias.rpm")); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, filepath.Join(root, "original.rpm")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(root, "original.rpm"), path); err != nil {
					t.Fatal(err)
				}
			case "one-artifact":
				requests = requests[:1]
			}
			source := holdNativeRPMQueryFixture(t, root)
			if err := source.retainPackages(t.Context(), requests, keys); err == nil {
				t.Fatal("untrusted package input reached the query snapshot")
			}
		})
	}
}

func TestNativeRPMQueryPackagesRejectRestoredBytesAndAncestorSwaps(t *testing.T) {
	for _, variant := range []string{"restored-bytes", "equal-byte-replacement", "ancestor-swap"} {
		t.Run(variant, func(t *testing.T) {
			root, requests, keys := nativeRPMQueryPackageFixture(t, "syswarden")
			source := holdNativeRPMQueryFixture(t, root)
			if err := source.retainPackages(t.Context(), requests, keys); err != nil {
				t.Fatal(err)
			}
			path := nativeRPMQueryLogical(root, filepath.Join(requests[0].Bundle, requests[0].Expected.Artifact.Filename))
			wire, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "restored-bytes":
				if err := os.WriteFile(path, []byte("transient mutation"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, wire, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			case "equal-byte-replacement":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, wire, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			case "ancestor-swap":
				parent := nativeRPMQueryLogical(root, nativeUpdateRoot+"/fixture")
				if err := os.Rename(parent, parent+".aside"); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(parent+".aside", parent); err != nil {
					t.Fatal(err)
				}
			}
			if err := source.copy(t.Context(), t.TempDir()); err == nil {
				t.Fatal("drifted authenticated source was copied for native consumption")
			}
		})
	}
}

func TestNativeRPMQueryAndPreparationHeadersBindImplicitPublishedSource(t *testing.T) {
	// This exercises the two independent wire consumers. The native verifier
	// and the manifest signature checks have separate archive-level fixtures.
	plan, contract := nativeRPMConsumerFixture(t)
	state := contract.Review
	plan.Source.Version, plan.Source.Artifact = "v4.10.4", nativeHistoricalRPMTestArtifact()
	plan.Candidate.Artifact.PackageName = "syswarden"
	plan.Candidate.Artifact.Filename = "syswarden-5.00.1-1.x86_64.rpm"
	var expected []nativeRPMQueryPackageInput
	for i, record := range []nativeUpdateArtifactRecord{plan.Source, plan.Candidate} {
		item := &state.Packages[i]
		image := state.Source[item.Input.Path]
		item.Input.Version, item.Input.Artifact = record.Version, record.Artifact
		item.Input.Path = filepath.Join(filepath.Dir(item.Input.Path), record.Artifact.Filename)
		image.Path, image.Identity.Size, image.SHA256 = item.Input.Path, record.Artifact.Size, record.Artifact.SHA256
		state.Source[item.Input.Path] = image
		item.Verification.ConsumedBytes = record.Artifact.Size
		for tag, value := range map[string]string{"NAME": "syswarden", "VERSION": strings.TrimPrefix(record.Version, "v")} {
			item.Header.Tags[tag] = nativeRPMQueryTag{Present: true, Kind: "string", Strings: [][]byte{[]byte(value)}}
		}
		expected = append(expected, item.Input)
		prepared := nativeRPMPreparedPackage{item.Input.Role, item.Input.Artifact.SHA256, item.Header, item.Verification}
		if err := attestNativeRPMPackageHeader(prepared, record, item.Input.Role); err != nil {
			t.Fatal("preparation rejected the bound header", err)
		}
	}
	if err := validateNativeRPMQueryPackages(state.Packages, expected, state.Source); err != nil {
		t.Fatal("query rejected the bound package pair", err)
	}
	candidate := &state.Packages[1]
	candidate.Input.Artifact.PackageName = ""
	expected[1].Artifact.PackageName = ""
	if err := validateNativeRPMQueryPackages(state.Packages, expected, state.Source); err == nil {
		t.Fatal("implicit current candidate name accepted")
	}
	plan.Candidate.Artifact = candidate.Input.Artifact
	prepared := nativeRPMPreparedPackage{candidate.Input.Role, candidate.Input.Artifact.SHA256, candidate.Header, candidate.Verification}
	if err := attestNativeRPMPackageHeader(prepared, plan.Candidate, "candidate"); err == nil {
		t.Fatal("preparation reused the source's implicit name for its candidate")
	}
}

func TestNativeRPMQueryPackagesBindNativeHeadersToRetainedProof(t *testing.T) {
	root, requests, keys := nativeRPMQueryPackageFixture(t, "syswarden-base")
	source := holdNativeRPMQueryFixture(t, root)
	if err := source.retainPackages(t.Context(), requests, keys); err != nil {
		t.Fatal(err)
	}
	state := nativeRPMQueryStateFixture(t)
	state.Source = source.images
	for _, input := range source.packages {
		header := nativeRPMQueryHeader{Tags: map[string]nativeRPMQueryTag{}}
		for name, kind := range nativeRPMQueryTagKinds() {
			header.Tags[name] = nativeRPMQueryTag{Kind: kind}
		}
		for name, value := range map[string]string{"NAME": input.Artifact.PackageName, "VERSION": strings.TrimPrefix(input.Version, "v"), "RELEASE": "1", "ARCH": "x86_64"} {
			header.Tags[name] = nativeRPMQueryTag{Present: true, Kind: "string", Strings: [][]byte{[]byte(value)}}
		}
		state.Packages = append(state.Packages, nativeRPMQueryPackage{Input: input, Header: header, Verification: nativeRPMQueryPackageVerification{Method: "rpmVerifySignatures", RequiredLevel: 3, ConsumedBytes: input.Artifact.Size}})
	}
	if err := validateNativeRPMQueryPackages(state.Packages, source.packages, source.images); err != nil {
		t.Fatal(err)
	}
	state.ProofSHA256 = ""
	var err error
	state.ProofSHA256, err = nativeRPMStateDigest(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireNativeRPMStateProof(state.ProofSHA256, state); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"missing-candidate", "swapped-roles", "wrong-version", "different-artifact", "different-signature", "header-only", "weakened-policy", "nonzero-vs-flags", "nonzero-vfy-flags", "native-refusal", "partial-body"} {
		t.Run(variant, func(t *testing.T) {
			raw, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			var mutated nativeRPMStateObservation
			if err := json.Unmarshal(raw, &mutated); err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "missing-candidate":
				mutated.Packages = mutated.Packages[:1]
			case "swapped-roles":
				mutated.Packages[0], mutated.Packages[1] = mutated.Packages[1], mutated.Packages[0]
			case "wrong-version":
				tag := mutated.Packages[0].Header.Tags["VERSION"]
				tag.Strings[0] = []byte("5.00.9")
				mutated.Packages[0].Header.Tags["VERSION"] = tag
			case "different-artifact":
				mutated.Packages[0].Input.Artifact.SHA256 = strings.Repeat("0", 64)
			case "different-signature":
				mutated.Packages[0].Input.SignatureSHA256 = strings.Repeat("0", 64)
			case "header-only":
				mutated.Packages[0].Verification = nativeRPMQueryPackageVerification{}
			case "weakened-policy":
				mutated.Packages[0].Verification.RequiredLevel = 1
			case "nonzero-vs-flags":
				mutated.Packages[0].Verification.VSFlags = 1
			case "nonzero-vfy-flags":
				mutated.Packages[0].Verification.VfyFlags = 1
			case "native-refusal":
				mutated.Packages[0].Verification.ReturnCode = 2
			case "partial-body":
				mutated.Packages[0].Verification.ConsumedBytes--
			}
			if err := validateNativeRPMQueryPackages(mutated.Packages, source.packages, source.images); err == nil {
				t.Fatal("detached native package header admitted")
			}
			if err := requireNativeRPMStateProof(state.ProofSHA256, &mutated); err == nil {
				t.Fatal("changed package header retained the old proof")
			}
		})
	}
}
