//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"

	"syswarden-cli/pkg/preparationdebt"
)

// PrepareAPKRemoval is the only operator entry for the prospective preparation
// route. Signed local inputs and an explicit assess/apply selection precede the
// same-process exec. No package registration snapshot is used as launch power;
// the actual keeper captures installed state only under the native OFD.
func PrepareAPKRemoval(ctx context.Context, request APKRemovalPreparationRequest) (result error) {
	if err := validateAPKRemovalPreparationRequest(request); err != nil {
		return err
	}
	// The original keeper admits only the exact absent-service image profile.
	// Its fresh scope, first-entry storage and actual retained owners are checked
	// before approval claim, journal creation or an executable mode effect.
	if ctx == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || !IsAlpine() {
		return errors.New("APK preparation requires the original root Linux AMD64 Alpine invocation")
	}
	bounded, cancel := context.WithTimeout(ctx, apkRemovalPreparationLifetime)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return err
	}
	if err := preparationdebt.Check(bounded, "/"); err != nil {
		return err
	}
	if err := refuseAPKRemovalPreparationDebt(bounded); err != nil {
		return err
	}
	bundle, err := openQualificationBundle(request.SourceBundle, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	manifestRaw, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, 0)
	if err != nil {
		return err
	}
	signature, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, 0)
	if err != nil {
		return err
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return err
	}
	manifest, err := verifySignedManifest(manifestRaw, signature, request.SourceVersion, keys)
	if err != nil {
		return err
	}
	filename, err := packageFilenameForName(request.SourceVersion, packageFormatAPK, "amd64", request.PackageName)
	if err != nil {
		return err
	}
	target := packageTarget{packageName: request.PackageName, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: filename, installer: "/sbin/apk"}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return err
	}
	if err := validateQualificationBundleInventory(bundle, artifact.Filename); err != nil {
		return err
	}
	archive, identity, err := openQualificationBundleFile(bundle, artifact.Filename, artifact.Size, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, archive.Close()) }()
	if _, err := verifyAPKRemovalReleaseDescriptor(bounded, archive, artifact); err != nil {
		return err
	}
	if err := attestNativePackageHeader(bounded, target, request.SourceVersion, archive); err != nil {
		return err
	}
	inventory, _, err := readAPKTransitionInventory(bounded, archive)
	if err != nil {
		return err
	}
	cli := ""
	for _, member := range inventory {
		if member.Stream == "apk-data" && member.Path == qualificationPackageCLIPath && !member.Directory {
			if cli != "" {
				return errors.New("APK preparation signed CLI is ambiguous")
			}
			cli = member.SHA256
		}
	}
	if !validSHA256(cli) {
		return errors.New("APK preparation signed source lacks its fixed CLI")
	}
	checksum, err := readAuthenticatedAPKRegistrationChecksum(bounded, archive)
	if err != nil {
		return err
	}
	selected := apkRemovalNativeIdentity{PackageName: request.PackageName, InstalledVersion: request.SourceVersion, APKChecksum: checksum}
	creator, err := observeAPKNativeProcess(bounded, os.Getpid())
	if err != nil || creator.Executable.SHA256 != cli {
		return errors.Join(errors.New("APK preparation must execute the exact signed installed source CLI"), err)
	}
	inputs, err := captureAPKRemovalPreparationRuntime(bounded)
	if err != nil {
		return err
	}
	if err := revalidateQualificationBundleFile(bundle, archive, artifact.Filename, identity, 0); err != nil {
		return err
	}
	original := &authenticatedAPKCandidate{target: target, version: request.SourceVersion, artifact: artifact, file: archive, manifest: manifestRaw, signature: signature, cliSHA256: cli, offline: true, uid: 0, keys: keys}
	backup, err := prepareAPKRemovalSourceBackup(bounded, original, selected, inputs)
	if backup != nil {
		defer func() { result = errors.Join(result, backup.Close()) }()
	}
	if err != nil {
		return err
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	deadline, _ := bounded.Deadline()
	bootNow, err := apkRemovalPreparationBootNano()
	if err != nil {
		return err
	}
	remaining := time.Until(deadline).Nanoseconds()
	if remaining <= 0 || remaining > int64(apkRemovalPreparationLifetime) || bootNow > 1<<63-1-remaining {
		return errors.New("APK preparation original deadline is invalid")
	}
	record := apkRemovalPreparationRecord{DeadlineBootNano: bootNow + remaining, Schema: apkRemovalPreparationIntentSchema, Operation: request.Operation, Approval: request.Approval, Challenge: challenge, BootID: backup.entry.BootID, Creator: creator, Selected: selected, Version: request.SourceVersion, ManifestSHA256: apkTransitionDigest(manifestRaw), SignatureSHA256: apkTransitionDigest(signature), ArchiveSHA256: artifact.SHA256, CLISHA256: cli}
	if err := validateAPKRemovalPreparationRecord(record); err != nil {
		return err
	}
	invocation := &apkRemovalPreparationInvocation{backup: backup, record: record}
	invocation.owner = invocation
	return backup.execGuardedOutside(bounded, invocation)
}

// Capture metadata only for the fixed independently reviewed distribution
// bytes. The existing startup constructor subsequently retains their actual
// descriptors and exact loader/boot configuration before creating any child.
func captureAPKRemovalPreparationRuntime(ctx context.Context) ([]apkRemovalRuntimeBinding, error) {
	paths := []string{"/lib/ld-musl-x86_64.so.1", "/sbin/apk", "/usr/lib/libapk.so.3.0.0", "/usr/lib/libcrypto.so.3", "/usr/lib/libssl.so.3", "/usr/lib/libz.so.1.3.2"}
	var inputs []apkRemovalRuntimeBinding
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- The six fixed distribution paths above are opened read-only. bindAPKRemovalRuntimeProfile verifies each member.
		if err != nil {
			return nil, err
		}
		observed, readErr := historicalNativeFile(file)
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		inputs = append(inputs, apkRemovalRuntimeBinding{Path: path, File: observed})
	}
	if _, err := bindAPKRemovalRuntimeProfile(inputs); err != nil {
		return nil, err
	}
	return inputs, nil
}
