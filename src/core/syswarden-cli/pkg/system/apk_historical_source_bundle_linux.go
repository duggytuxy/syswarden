//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type apkHistoricalSourceRequest struct{ bundle, version string }

func openAPKHistoricalSource(ctx context.Context, path, host string, target packageTarget, keys map[string]ed25519.PublicKey, verify func(context.Context, authenticatedAPKCandidate) error, expected *apkHistoricalSourceRecord, original bool) (returned *apkHistoricalSourceAuthority, result error) {
	if ctx == nil || verify == nil || target.packageName != "syswarden" || target.format != packageFormatAPK || target.architecture != "amd64" || target.os != "linux" {
		return nil, errors.New("historical APK source requires exact signed AMD64 source proof")
	}
	bundle, err := openQualificationBundle(path, os.Geteuid())
	if err != nil {
		return nil, err
	}
	source := &apkHistoricalSourceAuthority{host: host, bundle: bundle, files: map[string]*os.File{}, identities: map[string]qualificationFileIdentity{}}
	defer func() {
		if returned == nil {
			result = errors.Join(result, source.Close())
		}
	}()
	read := func(name string, maximum int64) ([]byte, error) {
		file, identity, err := openQualificationBundleFile(bundle, name, maximum, os.Geteuid())
		if err != nil {
			return nil, err
		}
		source.files[name] = file
		source.identities[name] = identity
		raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
		if err != nil || int64(len(raw)) > maximum {
			return nil, errors.Join(errors.New("historical APK source evidence exceeds bound"), err)
		}
		return raw, revalidateQualificationBundleFile(bundle, file, name, identity, os.Geteuid())
	}
	manifestRaw, err := read(updateManifestAssetName, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	signature, err := read(updateManifestSignatureAssetName, maxSignatureAssetBytes)
	if err != nil {
		return nil, err
	}
	manifest, err := verifySignedManifest(manifestRaw, signature, "v4.10.4", keys)
	if err != nil {
		return nil, err
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return nil, err
	}
	if err := validateQualificationBundleInventory(bundle, artifact.Filename); err != nil {
		return nil, err
	}
	file, identity, err := openQualificationBundleFile(bundle, artifact.Filename, artifact.Size, os.Geteuid())
	if err != nil {
		return nil, err
	}
	source.files[artifact.Filename] = file
	source.identities[artifact.Filename] = identity
	packagePath := filepath.Join(path, artifact.Filename)
	if err := verifySecurePackageForInstallation(file, packagePath, artifact, os.Geteuid()); err != nil {
		return nil, err
	}
	inventory := newNativeUpdateInventory()
	if err := readAPKHistoricalSourceArchive(ctx, file, inventory); err != nil {
		return nil, err
	}
	archive, err := inventory.finish()
	if err != nil {
		return nil, err
	}
	checksum, err := readAuthenticatedAPKRegistrationChecksum(ctx, file)
	if err != nil {
		return nil, err
	}
	record := nativeUpdateArtifactRecord{Version: "v4.10.4", Artifact: artifact, ManifestSHA256: apkTransitionDigest(manifestRaw), SignatureSHA256: apkTransitionDigest(signature), Archive: archive}
	cli, ok := nativeUpdateArchiveMember(archive, qualificationPackageCLIPath)
	if !ok {
		return nil, errors.New("historical APK source CLI is absent")
	}
	native := authenticatedAPKCandidate{target: target, version: "v4.10.4", artifact: artifact, file: file, path: packagePath, manifest: manifestRaw, signature: signature, cliSHA256: cli.SHA256, offline: true, uid: os.Geteuid(), keys: keys}
	if err := verify(ctx, native); err != nil {
		return nil, err
	}
	if err := verifySecurePackageForInstallation(file, packagePath, artifact, os.Geteuid()); err != nil {
		return nil, err
	}
	if original {
		source.record, err = observeAPKHistoricalSource(ctx, host, record, checksum)
		if err != nil {
			return nil, err
		}
	} else {
		if expected == nil {
			return nil, errors.New("post-native historical source proof is absent")
		}
		source.record = *expected
	}
	if source.record.Contract != apkHistoricalSourceContract || source.record.APKChecksum != checksum || !sameAPKHistoricalArtifact(source.record.Source, record) || expected != nil && !sameAPKHistoricalSource(expected, &source.record) {
		return nil, errors.New("historical APK source bundle differs from the reviewed original")
	}
	if err := source.Revalidate(ctx, false); err != nil {
		return nil, err
	}
	return source, nil
}

func sameAPKHistoricalArtifact(a, b nativeUpdateArtifactRecord) bool {
	left, err := apkExecutionJSON(a)
	if err != nil {
		return false
	}
	right, err := apkExecutionJSON(b)
	return err == nil && string(left) == string(right)
}

func retainAPKHistoricalSource(ctx context.Context, request *apkHistoricalSourceRequest, directory *pinnedServiceDirectory, candidate authenticatedAPKCandidate, services apkTransitionServices) (returned *apkHistoricalSourceAuthority, result error) {
	if request == nil {
		return nil, nil
	}
	if request.bundle == "" || request.version != "v4.10.4" || candidate.target.packageName != "syswarden" {
		return nil, errors.New("historical APK source requires an explicit protected 4.10.4 syswarden bundle")
	}
	target, err := historicalAPKSourceTarget(candidate.target.installer)
	if err != nil {
		return nil, err
	}
	original, err := openAPKHistoricalSource(ctx, request.bundle, services.hostRoot, target, candidate.keys, services.verifyNative, nil, true)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, original.Close()) }()
	if err := directory.root.Mkdir("historical-source", 0700); err != nil {
		return nil, err
	}
	retained, err := openExistingPinnedServiceDirectory(historicalAPKSourcePath(directory))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(retained)) }()
	artifact := original.record.Source.Artifact
	file, err := retained.root.OpenFile(artifact.Filename, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	copyErr := copyVerifiedQualificationPackage(original.bundle, artifact, file, os.Geteuid())
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return nil, err
	}
	for _, name := range []string{updateManifestAssetName, updateManifestSignatureAssetName} {
		held := original.files[name]
		raw, err := io.ReadAll(io.NewSectionReader(held, 0, original.identities[name].size))
		if err != nil {
			return nil, err
		}
		if err := writeAPKTransitionBytes(retained, name, raw); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(retained.sync(), directory.sync(), original.Revalidate(ctx, true)); err != nil {
		return nil, err
	}
	return openAPKHistoricalSource(ctx, historicalAPKSourcePath(directory), services.hostRoot, target, candidate.keys, services.verifyNative, &original.record, true)
}
