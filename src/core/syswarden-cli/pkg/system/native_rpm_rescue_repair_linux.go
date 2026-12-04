//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

// A repair reuses the archive installed by a cold-closed upgrade. The
// independently signed support package supplies the executing coordinator.
type rpmRescueRepairAuthority struct {
	OriginExecution   string            `json:"origin_execution"`
	OriginClosure     string            `json:"origin_closure"`
	OriginPreparation string            `json:"origin_preparation"`
	Original          rpmRescueArtifact `json:"original_package"`
	Coordinator       rpmRescueArtifact `json:"coordinator_package"`
	CoordinatorCLI    string            `json:"coordinator_cli_sha256"`
}

// A fresh upgrade requires an empty journal. Repair preserves exactly the
// verified installation origin and the preparation named by that execution.
func (a *rpmRescueRepairAuthority) acceptsJournalNames(names []string) bool {
	if a == nil {
		return len(names) == 0
	}
	return validSHA256(a.OriginExecution) && validSHA256(a.OriginPreparation) && len(names) == 2 &&
		slices.Contains(names, "execution-"+a.OriginExecution) && slices.Contains(names, "preparation-"+a.OriginPreparation)
}

func (a *rpmRescueRepairAuthority) verifyJournal(ctx context.Context, catalog *pinnedServiceDirectory) error {
	file, err := catalog.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := file.Readdirnames(3)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || !a.acceptsJournalNames(names) {
		return errors.Join(errors.New("stopped target has pre-existing native update debt"), readErr, closeErr)
	}
	if a == nil {
		return ctx.Err()
	}
	return config.VerifyNativeUpdateDebt(ctx)
}

func (a *rpmRescueRepairAuthority) reviewJournal(ctx context.Context) (result error) {
	if a == nil {
		return nil
	}
	root, err := openNativeUpdateDirectory(nativeUpdateRoot)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	return a.verifyJournal(ctx, root)
}

func originalRPMRescueArchive(ctx context.Context, execution string) (_ rpmRescueRepairAuthority, result error) {
	var source rpmRescueRepairAuthority
	if !validSHA256(execution) {
		return source, errors.New("RPM repair requires the original completed upgrade execution")
	}
	entry, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "execution-"+execution))
	if err != nil {
		return source, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(entry)) }()
	var closure rpmRescueReturnRecord
	raw, err := nativeUpdateRead(entry, "terminal-closed.json", &closure)
	if err != nil {
		return source, err
	}
	if err := config.ValidateRPMRescueReturnClosure(entry.root, execution, raw, 0, 0); err != nil {
		return source, err
	}
	ordinary, err := decodeRPMRescuePreparation(closure.OrdinaryReview, apkTransitionDigest(closure.OrdinaryReview))
	if err != nil || ordinary.Schema != "syswarden-rpm-rescue-preparation/v4" || ordinary.Native.Candidate.Artifact.PackageName != baseNativePackageName {
		return source, errors.Join(errors.New("RPM repair requires a cold-closed base upgrade"), err)
	}
	var plan nativeUpdateExecution
	planRaw, err := nativeUpdateRead(entry, "execution-plan.json", &plan)
	if err != nil || apkTransitionDigest(planRaw) != execution || plan.CandidateArtifactSHA256 != ordinary.Native.Candidate.Artifact.SHA256 || !validSHA256(plan.PreparationSHA256) {
		return source, errors.Join(errors.New("RPM repair origin differs from the original upgrade proposal"), err)
	}
	prep, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "preparation-"+plan.PreparationSHA256))
	if err != nil {
		return source, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(prep)) }()
	var original nativeUpdatePreparation
	rawPlan, err := nativeUpdateRead(prep, "plan.json", &original)
	candidate := ordinary.Native.Candidate
	if err != nil || apkTransitionDigest(rawPlan) != plan.PreparationSHA256 || original.Mode != "stopped-target" ||
		original.PackageName != baseNativePackageName || original.Format != packageFormatRPM ||
		original.Candidate.Version != candidate.Version || original.Candidate.Artifact != candidate.Artifact ||
		original.Candidate.ManifestSHA256 != candidate.ManifestSHA256 || original.Candidate.SignatureSHA256 != candidate.SignatureSHA256 {
		return source, errors.Join(errors.New("RPM repair origin preparation differs from the original signed package"), err)
	}
	source.OriginExecution = execution
	source.OriginClosure = apkTransitionDigest(raw)
	source.OriginPreparation = plan.PreparationSHA256
	source.Original = ordinary.Native.Candidate
	return source, ctx.Err()
}

func authenticateRPMRepairCoordinator(ctx context.Context, bundlePath, version string) (_ rpmRescueArtifact, _ string, result error) {
	var artifact rpmRescueArtifact
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return artifact, "", err
	}
	record, err := inspectNativeRPMManifest(bundlePath, version, baseNativePackageName, keys)
	if err != nil {
		return artifact, "", err
	}
	bundle, err := openQualificationBundle(bundlePath, 0)
	if err != nil {
		return artifact, "", err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	file, identity, err := openQualificationBundleFile(bundle, record.Artifact.Filename, record.Artifact.Size, 0)
	if err != nil {
		return artifact, "", err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := verifySecurePackageForInstallation(file, filepath.Join(bundlePath, record.Artifact.Filename), record.Artifact, 0); err != nil {
		return artifact, "", err
	}
	target, err := nativeUpdateTarget(version, packageFormatRPM, baseNativePackageName)
	if err != nil {
		return artifact, "", err
	}
	if err := attestNativePackageHeader(ctx, target, version, file); err != nil {
		return artifact, "", err
	}
	archive, err := readNativeUpdateArchiveTo(ctx, target, file, nil)
	if err != nil {
		return artifact, "", err
	}
	item, ok := nativeUpdateArchiveMember(archive, qualificationPackageCLIPath)
	if !ok || item.Kind != "file" || !validSHA256(item.SHA256) {
		return artifact, "", errors.New("RPM repair coordinator absent from its signed package")
	}
	if err := verifyRPMRescueCoordinator(ctx, item.SHA256); err != nil {
		return artifact, "", err
	}
	if err := revalidateQualificationBundleFile(bundle, file, record.Artifact.Filename, identity, 0); err != nil {
		return artifact, "", err
	}
	return rpmRescueArtifact{record.Version, record.Artifact, record.ManifestSHA256, record.SignatureSHA256}, item.SHA256, ctx.Err()
}

func (a *rpmRescueRepairAuthority) revalidate(ctx context.Context) error {
	if a == nil {
		return nil
	}
	origin, err := originalRPMRescueArchive(ctx, a.OriginExecution)
	if err != nil {
		return err
	}
	if origin.Original != a.Original || origin.OriginClosure != a.OriginClosure || origin.OriginPreparation != a.OriginPreparation {
		return errors.New("RPM repair authority differs from its closed installation origin")
	}
	return verifyRPMRescueCoordinator(ctx, a.CoordinatorCLI)
}

func validateNativeUpdatePairVersions(plan *nativeUpdatePreparation) error {
	if plan.rpmRepair == nil {
		return validateQualificationUpgrade(plan.Source.Version, plan.Candidate.Version)
	}
	original := plan.rpmRepair.Original
	if plan.Format != packageFormatRPM || plan.PackageName != baseNativePackageName || !validSHA256(plan.rpmRepair.OriginClosure) {
		return errors.New("invalid scope for an exact RPM repair")
	}
	for _, role := range []nativeUpdateArtifactRecord{plan.Source, plan.Candidate} {
		if role.Version != original.Version || role.Artifact != original.Artifact || role.ManifestSHA256 != original.ManifestSHA256 || role.SignatureSHA256 != original.SignatureSHA256 {
			return errors.New("RPM repair requires the exact original signed archive in both roles")
		}
	}
	return nil
}

func (r NativeUpdateRequest) validateRPMVersions() error {
	if r.rpmRepair == nil {
		return validateNativeRPMUpgrade(r.SourceVersion, r.CandidateVersion)
	}
	if r.SourceVersion != r.rpmRepair.Original.Version || r.CandidateVersion != r.SourceVersion || r.rpmRepair.Original.Artifact.PackageName != baseNativePackageName {
		return errors.New("RPM repair versions differ from the cold-closed original")
	}
	return nil
}

func (r rpmRescuePreparation) coordinator() string {
	if r.Repair != nil {
		return r.Repair.CoordinatorCLI
	}
	return r.Native.CandidateCLISHA256
}

func PrepareNativeRPMRescueRepair(ctx context.Context, request NativeUpdateRequest, origin, coordinatorBundle, coordinatorVersion string, nft func(context.Context) (string, error)) (*NativeUpdateReview, error) {
	authority, err := originalRPMRescueArchive(ctx, origin)
	if err != nil {
		return nil, err
	}
	authority.Coordinator, authority.CoordinatorCLI, err = authenticateRPMRepairCoordinator(ctx, coordinatorBundle, coordinatorVersion)
	if err != nil {
		return nil, err
	}
	request.SourceVersion, request.CandidateVersion = authority.Original.Version, authority.Original.Version
	request.rpmRepair = &authority
	return PrepareNativeRPMRescue(ctx, request, nft)
}

func openRPMRescueReturnDirectory(ctx context.Context, execution string, repair *rpmRescueRepairAuthority) (*pinnedServiceDirectory, bool, error) {
	leaf := "execution-" + execution
	d, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, leaf))
	if err == nil || repair == nil || !errors.Is(err, os.ErrNotExist) {
		return d, false, err
	}
	preparation, err := config.FindArchivedRPMRepair(ctx, execution, repair.OriginExecution)
	if err != nil {
		return nil, false, err
	}
	d, err = openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "preparation-"+preparation, leaf))
	return d, true, err
}

// Only the fully verified and published repair leaves the active journal.
// Moving the complete directory preserves every witnessed file and inode.
func archiveRPMRescueRepair(ctx context.Context, catalog, preparation, execution *pinnedServiceDirectory, digest, closure string) error {
	if err := config.VerifyRPMRescueReturnOtherDebt(ctx, digest); err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(execution, "terminal-closed.json", rpmRescueReturnRecordLimit)
	if err != nil || apkTransitionDigest(raw) != closure {
		return errors.Join(errors.New("RPM repair closure changed before archival"), err)
	}
	if err := attestRetainedDirectoryParent(nativeUpdateRoot, catalog, false); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(preparation.root.Name(), preparation, false); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(execution.root.Name(), execution, false); err != nil {
		return err
	}
	leaf := "execution-" + digest
	return unix.Renameat2(catalog.fd, leaf, preparation.fd, leaf, unix.RENAME_NOREPLACE)
}
