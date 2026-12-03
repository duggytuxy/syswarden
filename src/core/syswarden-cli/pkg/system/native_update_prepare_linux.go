//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func nativeUpdateContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, nil, errors.New("native update requires a bounded root Linux AMD64 coordinator")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, packageInstallationTimeout)
	return bounded, cancel, nil
}
func openNativeUpdateDirectory(path string) (*pinnedServiceDirectory, error) {
	d, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return nil, err
	}
	info, err := d.file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Gid != 0 {
		return nil, errors.Join(errors.New("native update custody is not a protected root directory"), err, closeAPKExecutionDirectory(d))
	}
	return d, nil
}
func openNativeUpdateRoot(create bool) (returned *pinnedServiceDirectory, result error) {
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(nativeUpdateRoot))
	if err != nil {
		return nil, err
	}
	defer func() {
		closeErr := closeAPKExecutionDirectory(parent)
		if closeErr != nil && returned != nil {
			closeErr = errors.Join(closeErr, closeAPKExecutionDirectory(returned))
			returned = nil
		}
		result = errors.Join(result, closeErr)
	}()
	if create {
		if err := parent.root.Mkdir(filepath.Base(nativeUpdateRoot), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := parent.sync(); err != nil {
			return nil, err
		}
	}
	d, err := openNativeUpdateDirectory(nativeUpdateRoot)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(d.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(errors.New("native update custody is already held"), closeAPKExecutionDirectory(d))
	}
	if err := attestRetainedDirectoryParent(filepath.Dir(nativeUpdateRoot), parent, false); err != nil {
		return nil, errors.Join(err, closeAPKExecutionDirectory(d))
	}
	return d, nil
}
func nativeUpdateWrite(d *pinnedServiceDirectory, name string, value any) error {
	raw, err := apkExecutionJSON(value)
	if err != nil {
		return err
	}
	return writeAPKTransitionBytes(d, name, raw)
}

const maxNativeUpdateRecordBytes = 16 << 20

func nativeUpdateRead(d *pinnedServiceDirectory, name string, value any) ([]byte, error) {
	raw, err := readAPKTransitionBytes(d, name, maxNativeUpdateRecordBytes)
	if err != nil {
		return nil, err
	}
	return raw, decodeAPKTransitionJSON(raw, value)
}
func nativeUpdateTarget(version, format, name string) (packageTarget, error) {
	filename, err := packageFilenameForName(version, format, "amd64", name)
	if err != nil {
		return packageTarget{}, err
	}
	installer := "/usr/bin/dpkg"
	if format == packageFormatRPM {
		installer = "/usr/bin/rpm"
	} else if format != packageFormatDEB {
		return packageTarget{}, errors.New("native update format is unsupported")
	}
	return packageTarget{packageName: name, os: "linux", architecture: "amd64", format: format, filename: filename, installer: installer}, nil
}
func nativeUpdateRegistration(ctx context.Context) (string, string, error) {
	executor := hostFirewallExecutor()
	claims, err := inspectNativeProductRegistrations(executor, func(path string) (bool, error) {
		_, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	})
	if err != nil {
		return "", "", err
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if len(claims) != 1 || claims[0].state != "installed" {
		return "", "", errors.New("native update requires one fully installed product identity")
	}
	format := ""
	switch claims[0].manager {
	case "dpkg-query":
		format = packageFormatDEB
		if err := nativeUpdateDEBSelectedRegistration(ctx, claims[0].name, "", nativeUpdateReadCommand); err != nil {
			return "", "", err
		}
	case "rpm":
		format = packageFormatRPM
	default:
		return "", "", errors.New("native update requires DEB or RPM; APK has separate custody")
	}
	return claims[0].name, format, nil
}

// Both archives remain separately authenticated. Source bytes never become a
// new approval for administrator configuration or for the candidate runtime.
func retainNativeUpdateBundle(ctx context.Context, bundlePath, version string, target packageTarget, destination *pinnedServiceDirectory) (_ nativeUpdateArtifactRecord, result error) {
	var empty nativeUpdateArtifactRecord
	if err := validateQualificationCandidateVersion(version); err != nil {
		return empty, err
	}
	bundle, err := openQualificationBundle(bundlePath, 0)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	manifestRaw, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, 0)
	if err != nil {
		return empty, err
	}
	signature, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, 0)
	if err != nil {
		return empty, err
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return empty, err
	}
	manifest, err := verifySignedManifest(manifestRaw, signature, version, keys)
	if err != nil {
		return empty, err
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return empty, err
	}
	if err := validateQualificationBundleInventory(bundle, artifact.Filename); err != nil {
		return empty, err
	}
	file, err := destination.root.OpenFile(artifact.Filename, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := copyVerifiedQualificationPackage(bundle, artifact, file, 0); err != nil {
		return empty, err
	}
	if err := attestNativePackageHeader(ctx, target, version, file); err != nil {
		return empty, err
	}
	archive, err := readNativeUpdateArchive(ctx, target, file)
	if err != nil {
		return empty, err
	}
	if err := verifySecurePackageForInstallation(file, filepath.Join(destination.file.Name(), artifact.Filename), artifact, 0); err != nil {
		return empty, err
	}
	for name, raw := range map[string][]byte{updateManifestAssetName: manifestRaw, updateManifestSignatureAssetName: signature} {
		if err := writeAPKTransitionBytes(destination, name, raw); err != nil {
			return empty, err
		}
	}
	if err := validateQualificationBundle(bundle, 0); err != nil {
		return empty, err
	}
	for name, raw := range map[string][]byte{updateManifestAssetName: manifestRaw, updateManifestSignatureAssetName: signature} {
		current, err := readQualificationBundleFile(bundle, name, int64(len(raw))+1, 0)
		if err != nil || !bytes.Equal(raw, current) {
			return empty, errors.New("native bundle manifest changed during retention")
		}
	}
	return nativeUpdateArtifactRecord{Version: version, Artifact: artifact, ManifestSHA256: apkTransitionDigest(manifestRaw), SignatureSHA256: apkTransitionDigest(signature), Archive: archive}, destination.sync()
}
func readNativeUpdateRetained(ctx context.Context, path string, expected nativeUpdateArtifactRecord, target packageTarget, helper io.Writer) (_ nativeUpdateArtifactRecord, result error) {
	bundle, err := openQualificationBundle(path, 0)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	manifestRaw, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, 0)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	signature, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, 0)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	manifest, err := verifySignedManifest(manifestRaw, signature, expected.Version, keys)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	if artifact != expected.Artifact || apkTransitionDigest(manifestRaw) != expected.ManifestSHA256 || apkTransitionDigest(signature) != expected.SignatureSHA256 {
		return nativeUpdateArtifactRecord{}, errors.New("retained native authentication differs from review")
	}
	file, identity, err := openQualificationBundleFile(bundle, artifact.Filename, artifact.Size, 0)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := verifySecurePackageForInstallation(file, filepath.Join(path, artifact.Filename), artifact, 0); err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	if err := attestNativePackageHeader(ctx, target, expected.Version, file); err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	archive, err := readNativeUpdateArchiveTo(ctx, target, file, helper)
	if err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	actual := nativeUpdateArtifactRecord{expected.Version, artifact, apkTransitionDigest(manifestRaw), apkTransitionDigest(signature), archive}
	wantRaw, _ := apkExecutionJSON(expected)
	gotRaw, _ := apkExecutionJSON(actual)
	if !bytes.Equal(wantRaw, gotRaw) {
		return nativeUpdateArtifactRecord{}, errors.New("retained complete native archive differs from review")
	}
	if err := revalidateQualificationBundleFile(bundle, file, artifact.Filename, identity, 0); err != nil {
		return nativeUpdateArtifactRecord{}, err
	}
	return actual, validateQualificationBundleInventory(bundle, artifact.Filename)
}

const nativeUpdatePreparationV1 = "syswarden-native-update-preparation/v1"
const nativeUpdatePreparationV2 = "syswarden-native-update-preparation/v2"

// This representation is available only for the authenticated published DEB.
// Its original hooks have no cooperative preparation reader to upgrade.
func nativeUpdateHistoricalDEBRelations(plan *nativeUpdatePreparation) bool {
	return plan.Format == packageFormatDEB && plan.PackageName == "syswarden" &&
		plan.Source.Version == "v4.10.4" && plan.SourceContract == "historical-4.10.4-deb-noop-upgrade-v1" &&
		plan.Source.Artifact.SHA256 == "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
}

func validateNativeUpdatePair(plan *nativeUpdatePreparation) error {
	if plan == nil || (plan.Schema != nativeUpdatePreparationV1 && plan.Schema != nativeUpdatePreparationV2) || (plan.Mode != "active" && plan.Mode != "inactive") || !validNativeProductPackageName(plan.PackageName) || (plan.Format != packageFormatDEB && plan.Format != packageFormatRPM) || !plan.RuntimeActivationPending {
		return errors.New("native update preparation contract is incomplete")
	}
	if err := validateQualificationUpgrade(plan.Source.Version, plan.Candidate.Version); err != nil {
		return err
	}
	candidate := plan.Candidate.Archive
	if candidate.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol {
		return errors.New("candidate lacks authenticated native preservation protocol")
	}
	if !validSHA256(plan.Source.Archive.DependenciesSHA256) || plan.Source.Archive.DependenciesSHA256 != candidate.DependenciesSHA256 {
		return errors.New("native update requires unchanged declared dependencies; dependency migration needs separate reviewed retention")
	}
	contract := nativeUpdateProtocol
	if plan.Source.Archive.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol {
		var err error
		contract, err = nativeUpdateHistoricalSource(plan.Format, plan.Source.Version, plan.PackageName, plan.Source.Archive.Scripts)
		if err != nil {
			return err
		}
	}
	if plan.Source.Archive.debPostInvoke {
		if plan.Format != packageFormatDEB || contract != nativeUpdateProtocol {
			return errors.New("Debian post-invoke source lacks authenticated cooperative lifecycle custody")
		}
		contract = nativeUpdateDEBPostInvokeSource
	}
	if plan.SourceContract != "" && plan.SourceContract != contract {
		return errors.New("source lifecycle contract changed")
	}
	plan.SourceContract = contract
	if plan.Schema == nativeUpdatePreparationV2 && !nativeUpdateHistoricalDEBRelations(plan) {
		return errors.New("native update preparation v2 requires the authenticated historical Debian source")
	}
	omitted, err := nativeDEBOmittedParents(plan.Format, plan.Source.Archive, candidate)
	if err != nil {
		return err
	}
	for _, original := range plan.Source.Archive.Members {
		candidateMember, ok := nativeUpdateArchiveMember(candidate, original.Path)
		if !ok && slices.Contains(omitted, original) {
			continue
		}
		if plan.Format == packageFormatRPM && nativeUpdateBuildIDKind(original.Path) != "" {
			if original.Path == nativeUpdateBuildIDRoot && !ok {
				return errors.New("RPM candidate omits shared build-ID root ownership")
			}
			if ok && (original.Kind != candidateMember.Kind || original.Mode != candidateMember.Mode || original.Target != candidateMember.Target) {
				return errors.New("RPM build-ID path changes type, mode or runtime role")
			}
			continue
		}
		if !ok || original.Kind != candidateMember.Kind || original.Mode != candidateMember.Mode || original.Target != candidateMember.Target {
			return errors.New("native update would remove or change ownership of a source payload member")
		}
		if strings.HasPrefix(original.Path, "usr/lib/systemd/") && original != candidateMember {
			return errors.New("native update requires unchanged package service definitions across manager refresh")
		}
	}
	for _, member := range candidate.Members {
		if _, ok := nativeUpdateArchiveMember(plan.Source.Archive, member.Path); !ok && member.Path != nativeActivationDescriptorPath && !nativeUpdateAdmissionAddition(plan, member) && !nativeUpdateCronWriterAddition(plan, member) && !(plan.Format == packageFormatRPM && nativeUpdateBuildIDKind(member.Path) != "") {
			return errors.New("native update has an unreviewed additional payload path")
		}
	}
	return nil
}
func observeNativeUpdate(ctx context.Context, plan *nativeUpdatePreparation, after bool, nft func(context.Context) (string, error)) (nativeUpdateObservation, error) {
	return observeNativePayload(ctx, nativeObservationInputsForUpdate(plan), after, nft)
}

func observeNativePayload(ctx context.Context, plan *nativePayloadObservationInputs, after bool, nft func(context.Context) (string, error)) (nativeUpdateObservation, error) {
	var result nativeUpdateObservation
	if ctx == nil || plan == nil || nft == nil {
		return result, errors.New("native update observation is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := admitNativeUpdateFormat(plan.Format); err != nil {
		return result, err
	}
	var err error
	if plan.Format == packageFormatDEB {
		archive := plan.Source.Archive
		if after {
			archive = plan.Candidate.Archive
		}
		if err := attestNativePayloadDPKGConfiguration(ctx, archive); err != nil {
			return result, err
		}
	}
	if err := attestNativeUpdateHistoricalAbortInputs(ctx, plan); err != nil {
		return result, err
	}
	result.HostSHA256, result.Core, result.ServiceDefinitions, result.ServiceReloadPending, err = observeNativeUpdateHostInputs(ctx, plan, nft)
	if err != nil {
		return result, err
	}
	if !after && len(result.ServiceReloadPending) != 0 {
		return result, errors.New("native update refuses preexisting manager reload debt")
	}
	result.AdministratorSHA256, err = observeNativeUpdateAdministratorInputs(ctx, plan, after, false)
	if err != nil {
		return result, err
	}
	result.PackagesSHA256, result.ReasonsSHA256, err = observeNativeUpdateDatabaseInputs(ctx, plan, after)
	if err != nil {
		return result, err
	}
	result.SourcePayloadSHA256, result.NativeScriptsSHA256, result.PayloadMetadataSHA256, err = captureNativeUpdatePayloadInputs(ctx, plan, after)
	if err != nil {
		return result, err
	}
	result.BuildIDUnrelatedSHA256, err = observeNativeUpdateBuildIDsInputs(ctx, plan, after, true)
	if err != nil {
		return result, err
	}
	if !after && result.Core != nil {
		source, ok := nativeUpdateArchiveMember(plan.Source.Archive, nativeActivationCorePath)
		if !ok || result.Core.Executable.SHA256 != source.SHA256 || result.Core.Executable.Identity.Links != 1 {
			return result, errors.New("running core is not the exact authenticated original package image")
		}
	}
	return result, ctx.Err()
}
func stableNativeUpdateObservation(ctx context.Context, plan *nativeUpdatePreparation, after bool, nft func(context.Context) (string, error)) (_ nativeUpdateObservation, result error) {
	if ctx == nil || plan == nil || nft == nil {
		return nativeUpdateObservation{}, errors.New("native update observation is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return nativeUpdateObservation{}, err
	}
	if err := admitNativeUpdateFormat(plan.Format); err != nil {
		return nativeUpdateObservation{}, err
	}
	if plan.Format == packageFormatRPM && plan.rpmState == nil {
		lease, err := holdNativeRPMConsumer(ctx, plan)
		if err != nil {
			return nativeUpdateObservation{}, err
		}
		defer func() { result = errors.Join(result, lease.Close()) }()
		copy := *plan
		copy.rpmState = lease.state
		observation, err := stableNativePayloadObservation(ctx, nativeObservationInputsForUpdate(&copy), after, nft)
		return observation, errors.Join(err, lease.Revalidate(ctx))
	}
	observation, err := stableNativePayloadObservation(ctx, nativeObservationInputsForUpdate(plan), after, nft)
	if err == nil && !after {
		err = revalidateHistoricalDEBThreatList(ctx, plan, nil)
	}
	return observation, err
}

func stableNativePayloadObservation(ctx context.Context, plan *nativePayloadObservationInputs, after bool, nft func(context.Context) (string, error)) (nativeUpdateObservation, error) {
	first, err := observeNativePayload(ctx, plan, after, nft)
	if err != nil {
		return first, err
	}
	second, err := observeNativePayload(ctx, plan, after, nft)
	if err != nil {
		return first, err
	}
	if !reflect.DeepEqual(first, second) {
		return first, errors.New("native update observation changed between independent captures")
	}
	return first, nil
}
func PrepareNativeUpdate(ctx context.Context, request NativeUpdateRequest, nft func(context.Context) (string, error)) (_ *NativeUpdateReview, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if nft == nil || (request.Mode != "active" && request.Mode != "inactive") || request.SourceBundle == "" || request.CandidateBundle == "" {
		return nil, errors.New("native update requires explicit active/inactive mode and both authenticated local bundles")
	}
	// Inspect the requested historical transition before creating any journal.
	// The authenticated source and selectors are checked again under custody.
	inspect := func(ctx context.Context) (string, string, error) {
		name, format, err := inspectNativeUpdatePreparationSource(ctx)
		if err == nil && format == packageFormatDEB && name == "syswarden" && request.SourceVersion == "v4.10.4" && request.Mode == "active" {
			err = checkHistoricalDEBThreatList(ctx)
		}
		return name, format, err
	}
	root, name, format, err := openAdmittedNativeUpdateRoot(ctx, inspect, openNativeUpdateRoot, func(ctx context.Context) error {
		return inspectNativeRPMBasePreflight(ctx, request)
	})
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	if err := validateQualificationUpgrade(request.SourceVersion, request.CandidateVersion); err != nil {
		return nil, err
	}
	if format == packageFormatDEB {
		if err := attestNativeUpdateSourceDPKGConfiguration(ctx, request, name); err != nil {
			return nil, err
		}
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	pending := ".pending-" + hex.EncodeToString(random[:])
	if err := root.root.Mkdir(pending, 0700); err != nil {
		return nil, err
	}
	if err := root.sync(); err != nil {
		return nil, err
	}
	directory, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, pending))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(directory)) }()
	plan := nativeUpdatePreparation{Schema: nativeUpdatePreparationV1, Mode: request.Mode, PackageName: name, Format: format, RuntimeActivationPending: true}
	for _, input := range []struct {
		name, path, version string
		out                 *nativeUpdateArtifactRecord
	}{{"source", request.SourceBundle, request.SourceVersion, &plan.Source}, {"candidate", request.CandidateBundle, request.CandidateVersion, &plan.Candidate}} {
		if err := directory.root.Mkdir(input.name, 0700); err != nil {
			return nil, err
		}
		child, err := openNativeUpdateDirectory(filepath.Join(directory.file.Name(), input.name))
		if err != nil {
			return nil, err
		}
		target, err := nativeUpdateTarget(input.version, format, name)
		if err == nil {
			*input.out, err = retainNativeUpdateBundle(ctx, input.path, input.version, target, child)
		}
		err = errors.Join(err, closeAPKExecutionDirectory(child))
		if err != nil {
			return nil, fmt.Errorf("retain authenticated %s: %w", input.name, err)
		}
	}
	if err := validateNativeUpdatePair(&plan); err != nil {
		return nil, err
	}
	if nativeUpdateHistoricalDEBRelations(&plan) {
		plan.Schema = nativeUpdatePreparationV2
	}
	plan.retainedPath = directory.file.Name()
	var rpmLease *nativeRPMConsumerCustody
	if plan.Format == packageFormatRPM {
		rpmLease, err = holdNativeRPMConsumer(ctx, &plan)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, rpmLease.Close()) }()
		plan.RPMHeaders, err = nativeRPMPreparedHeaders(rpmLease.state, &plan)
		if err != nil {
			return nil, err
		}
		plan.rpmState = rpmLease.state
	}
	plan.RPMBuildIDs, err = prepareNativeUpdateBuildIDs(ctx, &plan)
	if err != nil {
		return nil, err
	}
	plan.Original, err = stableNativeUpdateObservation(ctx, &plan, false, nft)
	if err != nil {
		return nil, err
	}
	if plan.Format == packageFormatDEB && nativeDEBCooperativeSource(plan.SourceContract) {
		if _, err := retainDEBSourcePayload(ctx, "/", directory, &plan); err != nil {
			return nil, err
		}
	}
	if rpmLease != nil {
		if err := errors.Join(rpmLease.Revalidate(ctx), rpmLease.Close()); err != nil {
			return nil, err
		}
		plan.rpmState = nil
	}
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return nil, err
	}
	digest := apkTransitionDigest(raw)
	if err := writeAPKTransitionBytes(directory, "plan.json", raw); err != nil {
		return nil, err
	}
	if err := root.root.Rename(pending, "preparation-"+digest); err != nil {
		return nil, err
	}
	if err := root.sync(); err != nil {
		return nil, err
	}
	return &NativeUpdateReview{digest, raw, true}, ctx.Err()
}
func loadNativeUpdatePreparation(ctx context.Context, digest string) (*pinnedServiceDirectory, *nativeUpdatePreparation, error) {
	if !validSHA256(digest) {
		return nil, nil, errors.New("native update preparation digest is invalid")
	}
	d, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "preparation-"+digest))
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*pinnedServiceDirectory, *nativeUpdatePreparation, error) {
		return nil, nil, errors.Join(err, closeAPKExecutionDirectory(d))
	}
	var plan nativeUpdatePreparation
	raw, err := nativeUpdateRead(d, "plan.json", &plan)
	if err != nil {
		return fail(err)
	}
	if apkTransitionDigest(raw) != digest {
		return fail(errors.New("native preparation digest changed"))
	}
	for _, input := range []struct {
		name string
		out  *nativeUpdateArtifactRecord
	}{{"source", &plan.Source}, {"candidate", &plan.Candidate}} {
		target, err := nativeUpdateTarget(input.out.Version, plan.Format, plan.PackageName)
		if err != nil {
			return fail(err)
		}
		*input.out, err = readNativeUpdateRetained(ctx, filepath.Join(d.file.Name(), input.name), *input.out, target, nil)
		if err != nil {
			return fail(err)
		}
	}
	if err := validateNativeUpdatePair(&plan); err != nil {
		return fail(err)
	}
	plan.retainedPath = d.file.Name()
	if err := validateNativeRPMPreparedHeaders(&plan); err != nil {
		return fail(err)
	}
	return d, &plan, nil
}
func nativeUpdateExecutionFor(plan *nativeUpdatePreparation, preparation string) (nativeUpdateExecution, error) {
	cli, ok := nativeUpdateArchiveMember(plan.Candidate.Archive, qualificationPackageCLIPath)
	if !ok || !validSHA256(cli.SHA256) {
		return nativeUpdateExecution{}, errors.New("candidate CLI identity is missing")
	}
	fence, err := nativeUpdateRequiredExecutableFence(plan)
	if err != nil {
		return nativeUpdateExecution{}, err
	}
	return nativeUpdateExecution{SourceExecutableFence: fence, Schema: "syswarden-native-update-execution/v1", PreparationSHA256: preparation, Mode: plan.Mode, PackageName: plan.PackageName, Format: plan.Format, SourceContract: plan.SourceContract, Original: plan.Original, SourceArtifactSHA256: plan.Source.Artifact.SHA256, CandidateArtifactSHA256: plan.Candidate.Artifact.SHA256, CandidateCLISHA256: cli.SHA256, RuntimeActivationPending: true}, nil
}
func ReviewNativeUpdate(ctx context.Context, digest string, nft func(context.Context) (string, error)) (_ *NativeUpdateReview, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if nft == nil {
		return nil, errors.New("native observation is unavailable")
	}
	root, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	d, plan, err := loadNativeUpdatePreparation(ctx, digest)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	if err := admitNativeUpdateFormat(plan.Format); err != nil {
		return nil, err
	}
	var rpmLease *nativeRPMConsumerCustody
	if plan.Format == packageFormatRPM {
		rpmLease, err = holdNativeRPMConsumer(ctx, plan)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, rpmLease.Close()) }()
		plan.rpmState = rpmLease.state
	}
	current, err := stableNativeUpdateObservation(ctx, plan, false, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, false); err != nil {
		return nil, err
	}
	execution, err := nativeUpdateExecutionFor(plan, digest)
	if err != nil {
		return nil, err
	}
	if rpmLease != nil {
		execution.RPMContract, err = prepareNativeRPMExecutionContract(ctx, rpmLease, plan, digest, root)
		if err != nil {
			return nil, err
		}
		if err := rpmLease.Close(); err != nil {
			return nil, err
		}
		plan.rpmState = nil
	}
	if cooperativeDEBCoordinator(execution) {
		if _, err := retainDEBSourcePayload(ctx, "/", d, plan); err != nil {
			return nil, err
		}
	}
	raw, err := apkExecutionJSON(execution)
	if err != nil {
		return nil, err
	}
	executionSHA := apkTransitionDigest(raw)
	if err := root.root.Mkdir("execution-"+executionSHA, 0700); err != nil {
		return nil, err
	}
	child, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "execution-"+executionSHA))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(child)) }()
	if err := writeAPKTransitionBytes(child, "execution-plan.json", raw); err != nil {
		return nil, err
	}
	if err := root.sync(); err != nil {
		return nil, err
	}
	if execution.RPMContract != nil {
		if err := writeNativeRPMReviewCustody(root, child, executionSHA, execution.RPMContract); err != nil {
			return nil, err
		}
	}
	return &NativeUpdateReview{executionSHA, raw, true}, ctx.Err()
}
