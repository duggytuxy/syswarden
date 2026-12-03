//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"syscall"
)

// A signed archive authenticates retained runtime bytes, not administrator
// ownership, native execution semantics or permission to restore or erase.
// All original inputs remain durable so a restarted observer can authenticate
// them again against its own compiled trust roots, without executing any file.
type apkRemovalOriginalRelease struct {
	Version         string         `json:"version"`
	Artifact        updateArtifact `json:"artifact"`
	ManifestSHA256  string         `json:"manifest_sha256"`
	SignatureSHA256 string         `json:"signature_sha256"`
}

const apkRemovalReleaseManifest = "original-release.json"
const apkRemovalReleaseSignature = "original-release.sig"
const apkRemovalReleaseArchive = "original-package.apk"

type apkRemovalReleaseLeaf struct {
	digest string
	limit  int64
}

func apkRemovalReleaseBinding(original *authenticatedAPKCandidate) *apkRemovalOriginalRelease {
	if original == nil {
		return nil
	}
	return &apkRemovalOriginalRelease{original.version, original.artifact, apkTransitionDigest(original.manifest), apkTransitionDigest(original.signature)}
}

func validateAPKRemovalOriginalReleaseRecord(r apkRemovalKeeperJournalRecord) error {
	if !apkRemovalKeeperReleaseSchema(r.Schema) {
		if r.OriginalRelease != nil {
			return errors.New("legacy APK journal cannot claim original release authentication")
		}
		return nil
	}
	p := r.OriginalRelease
	if p == nil || !validSHA256(p.ManifestSHA256) || !validSHA256(p.SignatureSHA256) {
		return errors.New("APK original release binding is incomplete")
	}
	filename, err := packageFilenameForName(p.Version, packageFormatAPK, "amd64", r.Plan.Original.Selected.PackageName)
	if err != nil || p.Artifact.Filename != filename || p.Artifact.Format != packageFormatAPK || p.Artifact.OS != "linux" || p.Artifact.Architecture != "amd64" || p.Artifact.Size <= 0 || p.Artifact.Size > maxPackageBytes || !validSHA256(p.Artifact.SHA256) {
		return errors.New("APK original release selection is unsupported")
	}
	return nil
}

func (j *apkRemovalKeeperJournal) releaseLeaves() map[string]apkRemovalReleaseLeaf {
	if j.record.OriginalRelease == nil {
		return nil
	}
	p := j.record.OriginalRelease
	return map[string]apkRemovalReleaseLeaf{
		apkRemovalReleaseManifest:  {p.ManifestSHA256, maxManifestBytes},
		apkRemovalReleaseSignature: {p.SignatureSHA256, maxSignatureAssetBytes},
		apkRemovalReleaseArchive:   {p.Artifact.SHA256, p.Artifact.Size},
	}
}

// Verification starts and ends with the exact archive descriptor. Native SHA-1
// is only an installed-registration binding; release authenticity uses Ed25519
// and SHA-256. No native command or retained executable runs here.
func verifyAPKRemovalOriginalRelease(ctx context.Context, record apkRemovalKeeperJournalRecord, manifest, signature []byte, file *os.File, keys map[string]ed25519.PublicKey) error {
	if ctx == nil || file == nil || record.OriginalRelease == nil {
		return errors.New("APK original release verification inputs are absent")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
		return err
	}
	p := record.OriginalRelease
	if apkTransitionDigest(manifest) != p.ManifestSHA256 || apkTransitionDigest(signature) != p.SignatureSHA256 {
		return errors.New("APK original signed inputs differ from the journal")
	}
	signed, err := verifySignedManifest(manifest, signature, p.Version, keys)
	if err != nil {
		return err
	}
	target := packageTarget{packageName: record.Plan.Original.Selected.PackageName, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: p.Artifact.Filename}
	artifact, err := signed.artifactFor(target)
	if err != nil || artifact != p.Artifact {
		return errors.New("APK original archive differs from the signed selection")
	}
	before, err := verifyAPKRemovalReleaseDescriptor(ctx, file, artifact)
	if err != nil {
		return err
	}
	if err := attestNativePackageHeader(ctx, target, p.Version, file); err != nil {
		return err
	}
	inventory, identity, err := readAPKTransitionInventory(ctx, file)
	if err != nil {
		return err
	}
	if p.Version != record.Plan.Original.Selected.InstalledVersion || !authenticatedAPKVersionMatches(p.Version, target.packageName, identity.version) {
		return errors.New("APK original installed revision differs from the authenticated archive")
	}
	checksum, err := readAuthenticatedAPKRegistrationChecksum(ctx, file)
	if err != nil || checksum != record.Plan.Original.Selected.APKChecksum {
		return errors.Join(errors.New("APK original registration differs from the authenticated archive"), err)
	}
	// Bind every retained runtime member, including the optional historical
	// descriptor. A current archive requires its descriptor, with no duplicates.
	if len(record.OriginalPayload.Files) != 5 {
		return errors.New("APK authenticated runtime requires the complete archive runtime set")
	}
	retained := map[string]apkOriginalPayloadEntry{}
	for _, entry := range record.OriginalPayload.Files {
		if _, duplicate := retained[entry.Path]; duplicate {
			return errors.New("APK original runtime member is duplicated")
		}
		retained[entry.Path] = entry
	}
	count := 0
	for _, member := range inventory {
		if member.Directory {
			continue
		}
		for path, entry := range retained {
			if member.Stream != "apk-data" || member.Path != "opt/syswarden/"+path {
				continue
			}
			if member.SHA256 != entry.SHA256 || member.Size != entry.Identity.Size || member.Mode < 0 || member.Mode > 07777 || int64(entry.Identity.Mode) != syscall.S_IFREG|member.Mode {
				return errors.New("APK retained runtime differs from authenticated package content or permissions")
			}
			count++
		}
	}
	if count != len(retained) || retained["bin/syswarden-cli"].SHA256 != record.Plan.Original.CLISHA256 {
		return errors.New("APK original runtime is incomplete or differs from its original coordinator")
	}
	after, err := verifyAPKRemovalReleaseDescriptor(ctx, file, artifact)
	if err != nil || before != after {
		return errors.Join(errors.New("APK original archive changed during authentication"), err)
	}
	return ctx.Err()
}

func verifyAPKRemovalReleaseDescriptor(ctx context.Context, file *os.File, artifact updateArtifact) (apkTransitionIdentity, error) {
	var empty apkTransitionIdentity
	info, err := file.Stat()
	if err != nil {
		return empty, err
	}
	before := apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if !info.Mode().IsRegular() || before.Links != 1 || int64(before.UID) != int64(os.Geteuid()) || int64(before.GID) != int64(os.Getegid()) || info.Mode() != 0600 && info.Mode() != 0400 || before.Size != artifact.Size {
		return empty, errors.New("APK original archive descriptor is unsafe")
	}
	digest := sha256.New()
	reader := io.NewSectionReader(file, 0, artifact.Size+1)
	buffer := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		n, err := reader.Read(buffer)
		if n != 0 {
			_, _ = digest.Write(buffer[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return empty, err
		}
	}
	if hex.EncodeToString(digest.Sum(nil)) != artifact.SHA256 {
		return empty, errors.New("APK original archive digest differs from signed release")
	}
	info, err = file.Stat()
	if err != nil || before != apkTransitionStat(info.Sys().(*syscall.Stat_t)) {
		return empty, errors.Join(errors.New("APK original archive changed while hashing"), err)
	}
	return before, nil
}

func (j *apkRemovalKeeperJournal) retainRelease(ctx context.Context, original *authenticatedAPKCandidate) error {
	for _, name := range []string{apkRemovalReleaseManifest, apkRemovalReleaseSignature, apkRemovalReleaseArchive} {
		binding := j.releaseLeaves()[name]
		var reader io.Reader
		var size int64
		switch name {
		case apkRemovalReleaseManifest:
			reader, size = bytes.NewReader(original.manifest), int64(len(original.manifest))
		case apkRemovalReleaseSignature:
			reader, size = bytes.NewReader(original.signature), int64(len(original.signature))
		default:
			reader, size = io.NewSectionReader(original.file, 0, j.record.OriginalRelease.Artifact.Size), j.record.OriginalRelease.Artifact.Size
		}
		if err := j.publish(ctx, name, reader, size); err != nil {
			return err
		}
		if err := j.capture(name, binding.digest, binding.limit); err != nil {
			return err
		}
	}
	return j.authenticateRelease(ctx, original.keys)
}

func (j *apkRemovalKeeperJournal) authenticateRelease(ctx context.Context, keys map[string]ed25519.PublicKey) error {
	if err := j.Revalidate(ctx); err != nil {
		return err
	}
	read := func(name string) ([]byte, error) {
		leaf, ok := j.leaves[name]
		if !ok {
			return nil, errors.New("APK original release input is missing")
		}
		return io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	}
	manifest, err := read(apkRemovalReleaseManifest)
	if err != nil {
		return err
	}
	signature, err := read(apkRemovalReleaseSignature)
	if err != nil {
		return err
	}
	if err := verifyAPKRemovalOriginalRelease(ctx, j.record, manifest, signature, j.leaves[apkRemovalReleaseArchive].file, keys); err != nil {
		return err
	}
	return j.Revalidate(ctx)
}
