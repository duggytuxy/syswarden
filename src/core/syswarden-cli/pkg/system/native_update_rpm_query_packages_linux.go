//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
)

type nativeRPMQueryPackageRequest struct {
	Bundle   string
	Expected nativeUpdateArtifactRecord
}
type nativeRPMQueryPackageInput struct {
	Role            string         `json:"role"`
	Path            string         `json:"path"`
	Version         string         `json:"version"`
	Artifact        updateArtifact `json:"artifact"`
	ManifestSHA256  string         `json:"manifest_sha256"`
	SignatureSHA256 string         `json:"signature_sha256"`
}
type nativeRPMQueryPackage struct {
	Input        nativeRPMQueryPackageInput        `json:"input"`
	Header       nativeRPMQueryHeader              `json:"header"`
	Verification nativeRPMQueryPackageVerification `json:"verification"`
}
type nativeRPMQueryPackageVerification struct {
	Method        string `json:"method"`
	VSFlags       uint32 `json:"vs_flags"`
	VfyFlags      uint32 `json:"vfy_flags"`
	RequiredLevel int    `json:"required_level"`
	ReturnCode    int    `json:"return_code"`
	ConsumedBytes int64  `json:"consumed_bytes"`
}

// The published v4 manifest has one implicit compatibility identity. Keep the
// signed artifact unchanged and resolve its native header name only for reads.
func nativeRPMManifestPackageName(role, version string, artifact updateArtifact) (string, error) {
	if role != "source" && role != "candidate" {
		return "", errors.New("RPM manifest package role is unsupported")
	}
	schema, err := manifestSchemaForVersion(version)
	if err != nil {
		return "", err
	}
	if schema == updateManifestIdentitySchema && validNativeProductPackageName(artifact.PackageName) {
		return artifact.PackageName, nil
	}
	if schema == updateManifestSchema && role == "source" && version == "v4.10.4" && artifact.PackageName == "" &&
		artifact.OS == "linux" && artifact.Architecture == "amd64" && artifact.Format == packageFormatRPM &&
		artifact.Filename == "syswarden-4.10.4-1.x86_64.rpm" && artifact.Size == 17303647 && artifact.SHA256 == "7e4a7a2bc0b4a9d7304c4e091547f8122da1c780b008a469117b7665c846b56c" {
		return compatibilityNativePackageName, nil
	}
	return "", errors.New("RPM manifest package identity is unsupported for its role and version")
}

// Retain package bytes and their authentication in the same watched source set
// as the installed RPM/DNF databases. No package-file query may use a live path.
// The caller closes the whole source on error; partial retention is not usable.
func (s *nativeRPMQuerySource) retainPackages(ctx context.Context, requests []nativeRPMQueryPackageRequest, keys map[string]ed25519.PublicKey) error {
	return s.retainPackageInputs(ctx, requests, keys, false)
}

// Only the non-authorizing RPM preflight may read external release bundles.
// Review and execution always require their original retained journal inputs.
func (s *nativeRPMQuerySource) retainPackageInputs(ctx context.Context, requests []nativeRPMQueryPackageRequest, keys map[string]ed25519.PublicKey, preflight bool) error {
	if err := s.revalidate(ctx); err != nil {
		return err
	}
	if len(requests) != 2 || len(s.packages) != 0 || (requests[0].Expected.Version == requests[1].Expected.Version) != s.exactRepair {
		return errors.New("native package query requires distinct source and candidate artifacts for one identity")
	}
	sourceName, sourceErr := nativeRPMManifestPackageName("source", requests[0].Expected.Version, requests[0].Expected.Artifact)
	candidateName, candidateErr := nativeRPMManifestPackageName("candidate", requests[1].Expected.Version, requests[1].Expected.Artifact)
	if sourceErr != nil || candidateErr != nil || sourceName != candidateName {
		return errors.Join(errors.New("native package query requires the same authenticated package identity"), sourceErr, candidateErr)
	}
	if s.exactRepair && (sourceName != baseNativePackageName || requests[0].Expected.Artifact != requests[1].Expected.Artifact || requests[0].Expected.ManifestSHA256 != requests[1].Expected.ManifestSHA256 || requests[0].Expected.SignatureSHA256 != requests[1].Expected.SignatureSHA256) {
		return errors.New("RPM repair requires the same original signed archive")
	}
	for index, request := range requests {
		want := request.Expected
		target, err := nativeUpdateTarget(want.Version, packageFormatRPM, sourceName)
		inJournal := strings.HasPrefix(request.Bundle, nativeUpdateRoot+"/")
		if err != nil || preflight == inJournal ||
			!filepath.IsAbs(request.Bundle) || request.Bundle == "/" || request.Bundle == nativeUpdateRoot || filepath.Clean(request.Bundle) != request.Bundle || want.Artifact.Size <= 0 || want.Artifact.Size > nativeRPMQueryFileLimit || !validSHA256(want.ManifestSHA256) || !validSHA256(want.SignatureSHA256) || s.dirs[request.Bundle] != nil {
			return errors.Join(errors.New("native package query input is outside retained update custody"), err)
		}
		path := nativeRPMQueryLogical(s.root, request.Bundle)
		if err = nativeRPMQueryParents(s.root, path, s.uid, s.gid); err != nil {
			return err
		}
		// Retain and watch every ancestor, so a parent swap followed by
		// restoration cannot hide behind identical final file bytes.
		for logical := request.Bundle; ; logical = filepath.Dir(logical) {
			if s.dirs[logical] == nil {
				d, err := openExistingPinnedServiceDirectory(nativeRPMQueryLogical(s.root, logical))
				if err != nil {
					return err
				}
				s.dirs[logical] = d
				info, err := d.file.Stat()
				if err != nil {
					return err
				}
				if _, err = nativeRPMQueryInfo(info, s.uid, s.gid, true); err != nil {
					return err
				}
				if _, err = unix.InotifyAddWatch(s.watch, fmt.Sprintf("/proc/self/fd/%d", d.fd), unix.IN_ATTRIB|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ONLYDIR); err != nil {
					return err
				}
			}
			if logical == "/" {
				break
			}
		}
		d := s.dirs[request.Bundle]
		if err = validateQualificationBundle(d.root, int(s.uid)); err != nil {
			return err
		}
		if err = validateQualificationBundleInventory(d.root, want.Artifact.Filename); err != nil {
			return err
		}
		for _, name := range []string{updateManifestAssetName, updateManifestSignatureAssetName, want.Artifact.Filename} {
			maximum := want.Artifact.Size
			if name == updateManifestAssetName {
				maximum = maxManifestBytes
			} else if name == updateManifestSignatureAssetName {
				maximum = maxSignatureAssetBytes
			}
			file, _, err := openQualificationBundleFile(d.root, name, maximum, int(s.uid))
			if err != nil {
				return err
			}
			logical := filepath.Join(request.Bundle, name)
			s.files[logical] = file
			info, err := file.Stat()
			if err != nil {
				return err
			}
			identity, err := nativeRPMQueryInfo(info, s.uid, s.gid, false)
			if err != nil {
				return err
			}
			digest, err := nativeRPMQueryHash(file)
			if err != nil {
				return err
			}
			s.images[logical] = nativeRPMQueryImage{logical, identity, digest}
		}
		read := func(name string) ([]byte, error) {
			logical := filepath.Join(request.Bundle, name)
			return io.ReadAll(io.NewSectionReader(s.files[logical], 0, s.images[logical].Identity.Size))
		}
		manifestBytes, err := read(updateManifestAssetName)
		if err != nil {
			return err
		}
		signature, err := read(updateManifestSignatureAssetName)
		if err != nil {
			return err
		}
		manifest, err := verifySignedManifest(manifestBytes, signature, want.Version, keys)
		if err != nil {
			return err
		}
		artifact, err := manifest.artifactFor(target)
		if err != nil || artifact != want.Artifact || apkTransitionDigest(manifestBytes) != want.ManifestSHA256 || apkTransitionDigest(signature) != want.SignatureSHA256 {
			return errors.Join(errors.New("native package authentication differs from retained review"), err)
		}
		logical := filepath.Join(request.Bundle, artifact.Filename)
		if s.images[logical].SHA256 != artifact.SHA256 || s.images[logical].Identity.Size != artifact.Size {
			return errors.New("native package bytes differ from signed manifest")
		}
		if err = attestNativePackageHeader(ctx, target, want.Version, s.files[logical]); err != nil {
			return err
		}
		s.packages = append(s.packages, nativeRPMQueryPackageInput{[]string{"source", "candidate"}[index], logical, want.Version, artifact, want.ManifestSHA256, want.SignatureSHA256})
	}
	return s.revalidate(ctx)
}

func (s *nativeRPMQuerySource) writePackageRequest(target string) error {
	wire, err := json.Marshal(s.packages)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(target, "query-packages.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400) // #nosec G304 -- Fixed request filename is exclusively created inside the private query snapshot directory.
	if err != nil {
		return err
	}
	_, err = file.Write(wire)
	return errors.Join(err, file.Close())
}

func validateNativeRPMQueryPackages(packages []nativeRPMQueryPackage, expected []nativeRPMQueryPackageInput, source map[string]nativeRPMQueryImage) error {
	if len(packages) != len(expected) || len(packages) != 0 && len(packages) != 2 {
		return errors.New("native package query lost source or candidate headers")
	}
	var sourceName string
	for index, item := range packages {
		input := item.Input
		if !reflect.DeepEqual(input, expected[index]) || input.Role != []string{"source", "candidate"}[index] {
			return errors.New("native package header belongs to different retained bytes")
		}
		for name, digest := range map[string]string{input.Path: input.Artifact.SHA256, filepath.Join(filepath.Dir(input.Path), updateManifestAssetName): input.ManifestSHA256, filepath.Join(filepath.Dir(input.Path), updateManifestSignatureAssetName): input.SignatureSHA256} {
			if !validSHA256(digest) || source[name].SHA256 != digest {
				return errors.New("native package header lacks exact retained authentication")
			}
		}
		if source[input.Path].Identity.Size != input.Artifact.Size || input.Artifact.Size <= 0 || input.Artifact.Size > nativeRPMQueryFileLimit {
			return errors.New("native package header input size differs")
		}
		// Header parsing and native tag presence cannot satisfy full verification.
		wantVerification := nativeRPMQueryPackageVerification{Method: "rpmVerifySignatures", RequiredLevel: 3, ConsumedBytes: input.Artifact.Size}
		if item.Verification != wantVerification {
			return errors.New("native package lacks exact full signature and digest verification")
		}
		if _, err := nativeRPMQueryHeaderInventory([]nativeRPMQueryHeader{item.Header}); err != nil {
			return err
		}
		key, err := nativeRPMQueryNEVRA(item.Header)
		name, nameErr := nativeRPMManifestPackageName(input.Role, input.Version, input.Artifact)
		want := strings.Join([]string{name, "0", strings.TrimPrefix(input.Version, "v"), "1", "x86_64"}, "\t")
		if err != nil || nameErr != nil || key != want || index == 1 && name != sourceName || item.Header.Tags["FILESTATES"].Present {
			return errors.Join(errors.New("native package-file header disagrees with authenticated identity"), err, nameErr)
		}
		sourceName = name
	}
	return nil
}
