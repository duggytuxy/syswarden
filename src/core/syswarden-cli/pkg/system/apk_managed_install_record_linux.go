//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"time"
)

const apkManagedInstallRecord = "managed-install-closed.json"

// The manifest and signature are JSON byte slices encoded as base64. Reserve
// the existing metadata budget separately from both maximum encoded lengths.
const maxAPKManagedInstallRecord = 16384 + 4*((maxManifestBytes+2)/3) + 4*((maxSignatureAssetBytes+2)/3)

type apkManagedRelease struct {
	Manifest        []byte         `json:"signed_manifest"`
	Signature       []byte         `json:"manifest_signature"`
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	ManifestSHA256  string         `json:"manifest_sha256"`
	SignatureSHA256 string         `json:"signature_sha256"`
	Artifact        updateArtifact `json:"artifact"`
	NativeChecksum  string         `json:"native_checksum"`
	CLISHA256       string         `json:"cli_sha256"`
	HookSHA256      string         `json:"hook_sha256"`
}

type apkManagedInstallClosed struct {
	Schema        string                   `json:"schema"`
	IntentSHA256  string                   `json:"intent_sha256"`
	Release       apkManagedRelease        `json:"release"`
	Native        apkLauncherNativeRecord  `json:"native"`
	Submission    apkManagedInstallWitness `json:"submission"`
	SuccessfulPID int                      `json:"successful_manager_pid"`
}

func validateAPKManagedInstallRecord(journal *pinnedServiceDirectory, plan string, witness *apkManagedInstallWitness, native apkLauncherNativeRecord, submitted string) error {
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return err
	}
	return validateAPKManagedInstallRecordWithKeys(journal, plan, witness, native, submitted, keys)
}

func validateAPKManagedInstallRecordWithKeys(journal *pinnedServiceDirectory, plan string, witness *apkManagedInstallWitness, native apkLauncherNativeRecord, submitted string, keys map[string]ed25519.PublicKey) error {
	release, err := readAPKManagedInstallClosureWithKeys(journal, plan, witness, native, submitted, keys)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return verifyRetainedAPKManagedArchive(ctx, journal, release)
}

func readAPKManagedInstallClosureWithKeys(journal *pinnedServiceDirectory, plan string, witness *apkManagedInstallWitness, native apkLauncherNativeRecord, submitted string, keys map[string]ed25519.PublicKey) (apkManagedRelease, error) {
	var empty apkManagedRelease
	if journal == nil || witness == nil || !validSHA256(plan) || !validSHA256(submitted) {
		return empty, errors.New("APK submitted origin is missing")
	}
	raw, err := readAPKTransitionBytes(journal, apkManagedInstallRecord, maxAPKManagedInstallRecord)
	if err != nil || apkTransitionDigest(raw) != submitted {
		return empty, errors.Join(errors.New("APK submitted origin differs from its receipt"), err)
	}
	var closed apkManagedInstallClosed
	if err := decodeAPKTransitionJSON(raw, &closed); err != nil {
		return empty, err
	}
	r := closed.Release
	name, err := packageFilenameForName(r.Version, packageFormatAPK, "amd64", r.Name)
	manifest, sigErr := verifySignedManifest(r.Manifest, r.Signature, r.Version, keys)
	if err != nil || sigErr != nil || r.ManifestSHA256 != apkTransitionDigest(r.Manifest) || r.SignatureSHA256 != apkTransitionDigest(r.Signature) {
		return empty, errors.Join(errors.New("APK closure lacks its original signed release"), err, sigErr)
	}
	artifact, err := manifest.artifactFor(packageTarget{packageName: r.Name, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: name, installer: "/sbin/apk"})
	if err != nil || artifact != r.Artifact || artifact.Size != witness.Archive.Size ||
		!validNativeProductPackageName(r.Name) || !strings.HasPrefix(r.Version, "v5.") ||
		r.Name != native.Name || r.Version != native.Version || r.NativeChecksum != native.Checksum ||
		!validAPKRetentionChecksum(native.Checksum) || !validSHA256(native.RecordSHA256) ||
		r.HookSHA256 != APKRecoveryHookSHA256() || !validSHA256(r.CLISHA256) {
		return empty, errors.New("managed APK closure differs from its signed selection or native registration")
	}
	if closed.Schema != "syswarden-apk-managed-install-closed/v1" || closed.IntentSHA256 != plan ||
		closed.Native != native || closed.Submission != *witness || closed.SuccessfulPID != witness.Manager.PID ||
		!witness.validFor(r) {
		return empty, errors.New("managed APK closure does not bind the original successful manager and signed submission")
	}
	return r, nil
}
