//go:build linux

package config

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"syscall"
)

const nativeRepairManifestName = "syswarden-update-manifest-v1.json"

//go:embed release_trust_roots.json
var nativeRepairReleaseRoots []byte

type nativeRepairReleaseManifest struct {
	Schema           string                            `json:"schema"`
	KeyID            string                            `json:"key_id"`
	Version          string                            `json:"version"`
	NativeTransition string                            `json:"native_transition,omitempty"`
	Artifacts        []nativeRepairDebtReleaseArtifact `json:"artifacts"`
}

func nativeRepairVerifyRelease(manifest, signature, roots []byte, expected nativeRepairDebtArtifact) error {
	var m nativeRepairReleaseManifest
	if len(manifest) > 64<<10 || nativeDebtJSON(manifest, &m) != nil || m.Schema != "syswarden-update-manifest/v3" || m.NativeTransition != "syswarden-native-dependency-retention/v1" || m.Version != expected.Version || len(m.Artifacts) != 6 || nativeDebtDigest(manifest) != expected.ManifestSHA256 || nativeDebtDigest(signature) != expected.SignatureSHA256 {
		return errors.New("cooperative repair lacks its canonical release manifest")
	}
	keys, err := DecodeReleaseTrustRoots(roots)
	if err != nil {
		return err
	}
	if err := VerifyNativeReleaseSignature(manifest, signature, keys[m.KeyID]); err != nil {
		return err
	}
	version, ok := nativeRepairDebtVersionNumbers(m.Version)
	if !ok || version[0] != 5 {
		return errors.New("cooperative repair requires a v5 release")
	}
	clean := m.Version[1:]
	for i, a := range m.Artifacts {
		name := []string{"syswarden", "syswarden-base"}[i/3]
		format := []string{"deb", "rpm", "apk"}[i%3]
		filename := []string{name + "_" + clean + "_amd64.deb", name + "-" + clean + "-1.x86_64.rpm", name + "_" + clean + "_x86_64.apk"}[i%3]
		if a.PackageName != name || a.OS != "linux" || a.Architecture != "amd64" || a.Format != format || a.Filename != filename || a.Size <= 0 || a.Size > 1<<30 || !nativeDebtHex(a.SHA256) {
			return errors.New("invalid cooperative release artifact inventory")
		}
	}
	if expected.Artifact.Format != "deb" || !slices.Contains(m.Artifacts, expected.Artifact) {
		return errors.New("cooperative repair DEB is absent from its signed manifest")
	}
	return nil
}

type nativeRepairContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r nativeRepairContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func nativeRepairVerifyBundle(ctx context.Context, prep *os.Root, role string, expected nativeRepairDebtArtifact, contract string, uid, gid uint32, roots []byte) (result error) {
	before, err := prep.Lstat(role)
	if err != nil {
		return err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || before.Mode() != os.ModeDir|0700 || st.Uid != uid || st.Gid != gid {
		return errors.New("cooperative release directory is unprotected")
	}
	bundle, err := prep.OpenRoot(role)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(bundle, prep, before)) }()
	manifest, err := nativeDebtRead(bundle, nativeRepairManifestName, uid, gid)
	if err != nil {
		return err
	}
	sig, err := nativeDebtRead(bundle, nativeRepairManifestName+".sig", uid, gid)
	if err != nil {
		return err
	}
	if err := nativeRepairVerifyRelease(manifest, sig, roots, expected); err != nil {
		return err
	}
	name := expected.Artifact.Filename
	names, err := nativeRepairDebtInventory(bundle)
	required := []string{name, nativeRepairManifestName, nativeRepairManifestName + ".sig"}
	slices.Sort(required)
	if err != nil || !slices.Equal(names, required) {
		return errors.New("unexpected files in retained signed repair bundle")
	}
	file, err := bundle.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	original, err := file.Stat()
	if err != nil {
		return err
	}
	st, ok = original.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || original.Mode() != 0600 || original.Size() != expected.Artifact.Size {
		return errors.New("retained cooperative DEB metadata differs")
	}
	hash := sha256.New()
	size := original.Size()
	n, err := io.Copy(hash, nativeRepairContextReader{ctx, io.NewSectionReader(file, 0, size)})
	if err != nil || n != size || hex.EncodeToString(hash.Sum(nil)) != expected.Artifact.SHA256 {
		return errors.Join(errors.New("retained cooperative DEB differs from its signed release"), err)
	}
	if err := nativeRepairReadDEBProfile(ctx, file, expected, contract); err != nil {
		return err
	}
	after, err := file.Stat()
	named, namedErr := bundle.Lstat(name)
	if err != nil || namedErr != nil || !nativeDebtSameStat(original, after) || !nativeDebtSameStat(original, named) {
		return errors.New("retained cooperative DEB changed during inspection")
	}
	if _, err := nativeRepairDebtOriginRecord(bundle, nativeRepairManifestName, expected.ManifestSHA256, uid, gid); err != nil {
		return err
	}
	if _, err := nativeRepairDebtOriginRecord(bundle, nativeRepairManifestName+".sig", expected.SignatureSHA256, uid, gid); err != nil {
		return err
	}
	return ctx.Err()
}
