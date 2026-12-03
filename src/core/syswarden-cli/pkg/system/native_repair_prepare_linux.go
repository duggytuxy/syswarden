//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const nativeRepairReviewLifetime = time.Hour

func openNativeRepairRoot(create bool) (returned *pinnedServiceDirectory, result error) {
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(nativeRepairRoot))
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
		if err := parent.root.Mkdir(filepath.Base(nativeRepairRoot), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := parent.sync(); err != nil {
			return nil, err
		}
	}
	directory, err := openNativeUpdateDirectory(nativeRepairRoot)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(directory.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(errors.New("native repair custody is already held"), closeAPKExecutionDirectory(directory))
	}
	if err := attestRetainedDirectoryParent(filepath.Dir(nativeRepairRoot), parent, false); err != nil {
		return nil, errors.Join(err, closeAPKExecutionDirectory(directory))
	}
	return directory, nil
}

func validateNativeRepairPreparation(plan nativeRepairPreparation) error {
	if _, err := config.DEBRepairExecutionSchemaFor(plan.Schema, plan.Source.DEBRemovalPolicy); err != nil {
		return err
	}
	if plan.Operation != nativeRepairOperation || !plan.ActivationAuthorityUnchanged || plan.PreparedAtUnix <= 0 || plan.ExpiresAtUnix <= plan.PreparedAtUnix || plan.ExpiresAtUnix-plan.PreparedAtUnix != int64(nativeRepairReviewLifetime/time.Second) {
		return errors.New("native repair preparation contract or review lifetime is invalid")
	}
	if err := validateNativeRepairSource(&plan.Source); err != nil {
		return err
	}
	if !nativeRepairRuntimeFile(plan.NativeManager, 0755) {
		return errors.New("native repair preparation lacks its original manager generation")
	}
	return validateNativeRepairRegistration(plan.Registration, plan.Source.PackageName, plan.Source.Origin.Artifact.Version)
}

func nativeRepairReviewCurrent(plan nativeRepairPreparation, now time.Time) error {
	if err := validateNativeRepairPreparation(plan); err != nil {
		return err
	}
	if now.Unix() < plan.PreparedAtUnix || now.Unix() >= plan.ExpiresAtUnix {
		return errors.New("native repair review expired or its clock moved backwards; prepare and independently review current state")
	}
	return nil
}

func nativeRepairExecutionFor(plan nativeRepairPreparation, digest string) (nativeRepairExecution, error) {
	if !validSHA256(digest) {
		return nativeRepairExecution{}, errors.New("native repair preparation digest is invalid")
	}
	if err := validateNativeRepairPreparation(plan); err != nil {
		return nativeRepairExecution{}, err
	}
	schema, err := config.DEBRepairExecutionSchemaFor(plan.Schema, plan.Source.DEBRemovalPolicy)
	if err != nil {
		return nativeRepairExecution{}, err
	}
	return nativeRepairExecution{Schema: schema, Operation: nativeRepairOperation, PreparationSHA256: digest, Source: plan.Source, Registration: plan.Registration, NativeManager: plan.NativeManager, ActivationAuthorityUnchanged: true}, nil
}

func observeNativeRepairRegistration(ctx context.Context, name, version string) (nativeRepairRegistration, error) {
	var empty nativeRepairRegistration
	if ctx == nil || !validNativeProductPackageName(name) {
		return empty, errors.New("native repair registration observation is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat, name)
	if err != nil {
		return empty, err
	}
	actual, err := parseNativeDEBRegistration(raw, name)
	if err != nil {
		return empty, err
	}
	registration := nativeRepairRegistration(actual)
	if err := validateNativeRepairRegistration(registration, name, version); err != nil {
		return empty, err
	}
	return registration, ctx.Err()
}

func nativeRepairRetainReview(root *pinnedServiceDirectory, prefix, recordName string, value any) (*NativeRepairReview, error) {
	if root == nil || root.file == nil || root.file.Name() != nativeRepairRoot || prefix != "preparation-" && prefix != "execution-" || prefix == "preparation-" && recordName != "plan.json" || prefix == "execution-" && recordName != "execution-plan.json" {
		return nil, errors.New("native repair review custody target is invalid")
	}
	if err := attestRetainedDirectoryParent(nativeRepairRoot, root, false); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(value)
	if err != nil {
		return nil, err
	}
	digest := apkTransitionDigest(raw)
	if _, err := root.root.Lstat(prefix + digest); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("native repair review already exists or its destination is ambiguous")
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
	directory, err := openNativeUpdateDirectory(filepath.Join(root.file.Name(), pending))
	if err != nil {
		return nil, err
	}
	writeErr := writeAPKTransitionBytes(directory, recordName, raw)
	writeErr = errors.Join(writeErr, closeAPKExecutionDirectory(directory))
	if writeErr != nil {
		return nil, writeErr
	}
	// Do not replace an existing review or execution. Unknown pending custody
	// remains visible debt on failure; no mutation is inferred from its name.
	if _, err := root.root.Lstat(prefix + digest); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("native repair review already exists or its destination is ambiguous")
	}
	if err := unix.Renameat2(root.fd, pending, root.fd, prefix+digest, unix.RENAME_NOREPLACE); err != nil {
		return nil, err
	}
	if err := root.sync(); err != nil {
		return nil, err
	}
	if err := attestRetainedDirectoryParent(nativeRepairRoot, root, false); err != nil {
		return nil, err
	}
	return &NativeRepairReview{SHA256: digest, Record: raw, ActivationAuthorityUnchanged: true}, nil
}

// PrepareNativeRepair records only freshly observed, authenticated source state.
// It accepts one closed update origin, never a caller-selected replacement bundle.
func PrepareNativeRepair(ctx context.Context, request NativeRepairRequest, nft func(context.Context) (string, error)) (_ *NativeRepairReview, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if (request.Mode != "active" && request.Mode != "inactive") || !validSHA256(request.OriginUpdateSHA256) || nft == nil {
		return nil, errors.New("native repair requires an explicit mode and exact closed update origin")
	}
	updateRoot, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(updateRoot)) }()
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	repairRoot, err := openNativeRepairRoot(true)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(repairRoot)) }()
	manager, err := holdNativeUpdateInstaller("/usr/bin/dpkg")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, manager.Close()) }()
	source, err := inspectNativeRepairSourceWithRoot(ctx, request, nft, updateRoot, "")
	if err != nil {
		return nil, err
	}
	registration, err := observeNativeRepairRegistration(ctx, source.PackageName, source.Origin.Artifact.Version)
	if err != nil {
		return nil, err
	}
	if err := manager.Validate(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	schema := "syswarden-native-repair-preparation/v1"
	if source.Origin.Artifact.Archive.debPostInvoke {
		schema = config.DEBRepairReceiptPreparationSchema
	}
	plan := nativeRepairPreparation{Schema: schema, Operation: nativeRepairOperation, Source: *source, Registration: registration, NativeManager: manager.expected, PreparedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(nativeRepairReviewLifetime).Unix(), ActivationAuthorityUnchanged: true}
	if err := nativeRepairReviewCurrent(plan, now); err != nil {
		return nil, err
	}
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	review, err := nativeRepairRetainReview(repairRoot, "preparation-", "plan.json", plan)
	if err != nil {
		return nil, err
	}
	return review, ctx.Err()
}

func loadNativeRepairPreparation(ctx context.Context, updateRoot *pinnedServiceDirectory, digest string) (*pinnedServiceDirectory, nativeRepairPreparation, error) {
	var empty nativeRepairPreparation
	if ctx == nil || !validSHA256(digest) {
		return nil, empty, errors.New("native repair preparation read is incomplete")
	}
	directory, err := openNativeUpdateDirectory(filepath.Join(nativeRepairRoot, "preparation-"+digest))
	if err != nil {
		return nil, empty, err
	}
	fail := func(err error) (*pinnedServiceDirectory, nativeRepairPreparation, error) {
		return nil, empty, errors.Join(err, closeAPKExecutionDirectory(directory))
	}
	plan, err := readNativeRepairPreparationWithOrigin(ctx, directory, digest, func(ctx context.Context, expected nativeRepairOrigin) (nativeRepairOrigin, error) {
		return authenticateNativeRepairOriginWithRoot(ctx, updateRoot, expected)
	})
	if err != nil {
		return fail(err)
	}
	return directory, plan, nil
}

// Like the execution reader, this returns authenticated data, not live mutation
// authority. Apply must retain the original archive and all conflict custody.
func readNativeRepairPreparationWithOrigin(ctx context.Context, directory *pinnedServiceDirectory, digest string, authenticate func(context.Context, nativeRepairOrigin) (nativeRepairOrigin, error)) (nativeRepairPreparation, error) {
	var empty nativeRepairPreparation
	if ctx == nil || directory == nil || directory.file == nil || directory.root == nil || !validSHA256(digest) || authenticate == nil {
		return empty, errors.New("native repair preparation read lacks bounded authenticated inputs")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	directoryBefore, err := directory.file.Stat()
	if err != nil {
		return empty, err
	}
	before, err := directory.root.Lstat("plan.json")
	if err != nil {
		return empty, err
	}
	var plan nativeRepairPreparation
	raw, err := nativeUpdateRead(directory, "plan.json", &plan)
	if err != nil || apkTransitionDigest(raw) != digest || plan.Operation != nativeRepairOperation || !plan.ActivationAuthorityUnchanged {
		return empty, errors.Join(errors.New("native repair preparation digest or operation differs"), err)
	}
	if _, err := config.DEBRepairExecutionSchemaFor(plan.Schema, plan.Source.DEBRemovalPolicy); err != nil {
		return empty, err
	}
	origin, err := authenticate(ctx, plan.Source.Origin)
	if err != nil {
		return empty, err
	}
	if err := attestNativeRepairOriginRecord(plan.Source.Origin, origin); err != nil {
		return empty, err
	}
	plan.Source.Origin = origin
	if err := validateNativeRepairPreparation(plan); err != nil {
		return empty, err
	}
	confirmed, err := readAPKTransitionBytes(directory, "plan.json", 16<<20)
	after, statErr := directory.root.Lstat("plan.json")
	directoryAfter, directoryErr := directory.file.Stat()
	named, namedErr := os.Lstat(directory.file.Name())
	if err != nil || statErr != nil || directoryErr != nil || namedErr != nil || !bytes.Equal(raw, confirmed) || !sameWireGuardDefinitionIdentity(before, after) || !sameWireGuardDefinitionIdentity(directoryBefore, directoryAfter) || !sameWireGuardDefinitionIdentity(directoryBefore, named) {
		return empty, errors.New("native repair preparation custody changed during origin authentication")
	}
	return plan, ctx.Err()
}

// ReviewNativeRepair creates a distinct one-shot execution proposal after fresh
// origin, host, manager and native registration observations. It executes no dpkg.
func ReviewNativeRepair(ctx context.Context, digest string, nft func(context.Context) (string, error)) (_ *NativeRepairReview, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if nft == nil || !validSHA256(digest) {
		return nil, errors.New("native repair review requires an exact preparation and independent observation")
	}
	updateRoot, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(updateRoot)) }()
	repairRoot, err := openNativeRepairRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(repairRoot)) }()
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	directory, plan, err := loadNativeRepairPreparation(ctx, updateRoot, digest)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(directory)) }()
	if err := nativeRepairReviewCurrent(plan, time.Now().UTC()); err != nil {
		return nil, err
	}
	manager, err := holdNativeUpdateInstaller("/usr/bin/dpkg")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, manager.Close()) }()
	if manager.expected != plan.NativeManager {
		return nil, errors.New("native repair manager generation changed after preparation")
	}
	current, err := inspectNativeRepairSourceWithRoot(ctx, NativeRepairRequest{Mode: plan.Source.Mode, OriginUpdateSHA256: plan.Source.Origin.UpdateExecutionSHA256}, nft, updateRoot, plan.Source.Schema)
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairReviewedSource(plan.Source, *current); err != nil {
		return nil, err
	}
	registration, err := observeNativeRepairRegistration(ctx, plan.Source.PackageName, plan.Source.Origin.Artifact.Version)
	if err != nil || registration != plan.Registration {
		return nil, errors.Join(errors.New("native repair registration changed after preparation"), err)
	}
	if err := manager.Validate(); err != nil {
		return nil, err
	}
	if err := nativeRepairReviewCurrent(plan, time.Now().UTC()); err != nil {
		return nil, err
	}
	execution, err := nativeRepairExecutionFor(plan, digest)
	if err != nil {
		return nil, err
	}
	review, err := nativeRepairRetainReview(repairRoot, "execution-", "execution-plan.json", execution)
	if err != nil {
		return nil, err
	}
	return review, ctx.Err()
}

func nativeRepairOriginalArchivePath(source nativeRepairSource) string {
	return filepath.Join(nativeUpdateRoot, "preparation-"+source.Origin.UpdatePreparationSHA256, "candidate", source.Origin.Artifact.Artifact.Filename)
}
