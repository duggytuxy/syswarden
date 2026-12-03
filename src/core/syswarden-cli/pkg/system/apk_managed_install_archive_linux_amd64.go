//go:build linux && amd64

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
)

type apkManagedInstallSource struct {
	release   apkManagedRelease
	inventory []apkTransitionMember
	file      *os.File
	binding   apkRemovalLaunchArchiveBinding
}

func openAPKManagedInstallSource(ctx context.Context, path, name, version string, keys map[string]ed25519.PublicKey, verify func(context.Context, authenticatedAPKCandidate) error) (_ *apkManagedInstallSource, result error) {
	if ctx == nil || !validNativeProductPackageName(name) || validateQualificationCandidateVersion(version) != nil || verify == nil {
		return nil, errors.New("APK first installation requires an exact release bundle and package identity")
	}
	uid := os.Geteuid()
	bundle, err := openQualificationBundle(path, uid)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	m, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, uid)
	if err != nil {
		return nil, err
	}
	s, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, uid)
	if err != nil {
		return nil, err
	}
	manifest, err := verifySignedManifest(m, s, version, keys)
	if err != nil {
		return nil, err
	}
	filename, err := packageFilenameForName(version, packageFormatAPK, "amd64", name)
	if err != nil {
		return nil, err
	}
	target := packageTarget{packageName: name, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: filename, installer: "/sbin/apk"}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return nil, err
	}
	if err := validateQualificationBundleInventory(bundle, artifact.Filename); err != nil {
		return nil, err
	}
	file, id, err := openQualificationBundleFile(bundle, artifact.Filename, maxPackageBytes, uid)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	c := authenticatedAPKCandidate{file: file, path: filepath.Join(path, artifact.Filename), artifact: artifact, version: version, target: target, uid: uid, offline: true, keys: keys}
	if err := verify(ctx, c); err != nil {
		return nil, err
	}
	sealed, err := sealAPKRemovalLaunchArchiveCopy(ctx, &c)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, sealed.Close())
		}
	}()
	binding, err := attestAPKRemovalLaunchArchiveFile(sealed)
	if err != nil {
		return nil, err
	}
	digest, err := hashAPKRemovalLaunchArchive(ctx, sealed, binding.Identity.Size)
	if err != nil || binding.Identity.Size != artifact.Size || digest != artifact.SHA256 {
		return nil, errors.Join(errors.New("sealed APK differs from the release manifest"), err)
	}
	if err := revalidateQualificationBundleFile(bundle, file, artifact.Filename, id, uid); err != nil {
		return nil, err
	}
	release := apkManagedRelease{
		Manifest: m, Signature: s, Name: name, Version: version, Artifact: artifact,
		ManifestSHA256: apkTransitionDigest(m), SignatureSHA256: apkTransitionDigest(s),
	}
	inventory, err := inspectAPKManagedReleaseMembers(ctx, sealed, &release)
	if err != nil {
		return nil, err
	}
	candidate := &apkManagedInstallSource{file: sealed, binding: binding, inventory: inventory, release: release}
	return candidate, nil
}

func (a *apkManagedInstallSource) attestPayload(files []apkLauncherPayloadFile, native apkLauncherNativeRecord) error {
	if a == nil || !apkPayloadUsesManagedHook(files) || native.Name != a.release.Name || native.Version != a.release.Version || native.Checksum != a.release.NativeChecksum {
		return errors.New("fresh APK registration differs from the selected signed APK")
	}
	actual := make(map[string]apkLauncherPayloadFile, len(files))
	for _, f := range files {
		if _, same := actual[f.Path]; same {
			return errors.New("duplicate fresh APK payload observation")
		}
		actual[f.Path] = f
	}
	for _, m := range a.inventory {
		if m.Stream != "apk-data" || m.Directory {
			continue
		}
		f, ok := actual[m.Path]
		if !ok || f.Identity.Size != m.Size || f.SHA256 != m.SHA256 || int64(f.Identity.Mode) != 0100000|m.Mode || f.Identity.UID != 0 || f.Identity.GID != 0 || f.Identity.Links != 1 {
			return errors.New("installed APK file differs from the submitted signed inventory")
		}
		delete(actual, m.Path)
	}
	if len(actual) != 0 {
		return errors.New("installed APK payload contains an unlisted member")
	}
	return nil
}
