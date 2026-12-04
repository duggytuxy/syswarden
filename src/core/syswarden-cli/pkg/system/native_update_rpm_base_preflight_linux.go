//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// The cooperative RPM preflight has no journal, durable approval or child
// transaction. Hold protected package descriptors and native databases through
// the confined read, and discard all observation state when it returns.
func inspectNativeRPMBasePreflight(ctx context.Context, request NativeUpdateRequest) error {
	return withNativeRPMBasePreflight(ctx, request, false, func(plan *nativeUpdatePreparation, state *nativeRPMStateObservation, lease *nativeRPMConsumerCustody) error {
		if err := classifyNativeRPMBasePreflight(ctx, plan, state); err != nil {
			return err
		}
		if err := lease.retainObservedRuntime(ctx, plan, state); err != nil {
			return fmt.Errorf("RPM base preflight could not retain its original runtime: %w", err)
		}
		if _, err := prepareNativeRPMGuardContract(ctx, lease); err != nil {
			return fmt.Errorf("RPM base native guard contract could not be established: %w", err)
		}
		return errors.New("cooperative RPM base guard prerequisites checked; native handoff and terminal effects are unqualified")
	})
}

type nativeRPMBaseInspector func(*nativeUpdatePreparation, *nativeRPMStateObservation, *nativeRPMConsumerCustody) error

func withNativeRPMBasePreflight(ctx context.Context, request NativeUpdateRequest, stopped bool, inspect nativeRPMBaseInspector) error {
	return withNativeRPMBasePair(ctx, request, stopped, true, inspect)
}

// After native completion, the source cannot be selected for another upgrade.
// Authenticate the two already retained archives with the journal protocol and
// inspect the actual installed registration without requesting a second solve.
func withRetainedRPMRescuePair(ctx context.Context, request NativeUpdateRequest, preparation string, inspect nativeRPMBaseInspector) error {
	if filepath.Clean(preparation) != preparation || filepath.Dir(preparation) != nativeUpdateRoot ||
		!strings.HasPrefix(filepath.Base(preparation), "preparation-") || !validSHA256(strings.TrimPrefix(filepath.Base(preparation), "preparation-")) ||
		request.SourceBundle != filepath.Join(preparation, "source") || request.CandidateBundle != filepath.Join(preparation, "candidate") {
		return errors.New("retained stopped RPM pair is outside its original preparation")
	}
	return withNativeRPMBasePair(ctx, request, false, false, inspect)
}

func validateNativeRPMUpgrade(sourceVersion, candidateVersion string) error {
	if sourceVersion == candidateVersion {
		if _, err := parseReleaseVersion(sourceVersion); err == nil {
			return errors.New("RPM updates require a newer candidate. After a same-version reinstall attempt, preserve the DNF transaction output and run rpm -V --noscripts with the installed package name")
		}
	}
	return validateQualificationUpgrade(sourceVersion, candidateVersion)
}

func withNativeRPMBasePair(ctx context.Context, request NativeUpdateRequest, stopped, external bool, inspect nativeRPMBaseInspector) (result error) {
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return err
	}
	if err := validateNativeRPMUpgrade(request.SourceVersion, request.CandidateVersion); err != nil {
		return err
	}
	var requests []nativeRPMQueryPackageRequest
	for _, input := range []struct{ role, bundle, version string }{
		{"source", request.SourceBundle, request.SourceVersion},
		{"candidate", request.CandidateBundle, request.CandidateVersion},
	} {
		record, err := inspectNativeRPMBaseManifest(input.bundle, input.version, keys)
		if err != nil {
			return fmt.Errorf("RPM base %s release bundle: %w", input.role, err)
		}
		requests = append(requests, nativeRPMQueryPackageRequest{input.bundle, record})
	}
	// Create the query directory before watching the bundles' ancestors. A
	// legitimate bundle below /run must not observe our own temporary entry.
	scratch, err := openNativeRPMQueryScratch()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRPMQueryScratch(scratch)) }()
	source, err := holdNativeRPMQueryDatabases(ctx, "/", 0, 0, stopped)
	if err != nil {
		return fmt.Errorf("RPM base preflight needs protected installed package and reason databases: %w", err)
	}
	source.stoppedReview = stopped
	lease := newNativeRPMConsumerCustody(source)
	defer func() { result = errors.Join(result, lease.Close()) }()
	if err := source.retainPackageInputs(ctx, requests, keys, external); err != nil {
		return fmt.Errorf("RPM base preflight could not bind both release archives: %w", err)
	}
	plan := nativeUpdatePreparation{Schema: nativeUpdatePreparationV1, Format: packageFormatRPM, Mode: request.Mode, PackageName: baseNativePackageName, RuntimeActivationPending: true}
	for i, record := range []*nativeUpdateArtifactRecord{&plan.Source, &plan.Candidate} {
		*record = requests[i].Expected
		file := source.files[filepath.Join(requests[i].Bundle, record.Artifact.Filename)]
		inventory := newNativeUpdateInventory()
		inventory.format = packageFormatRPM
		if err := readNativeUpdateRPM(ctx, file, inventory, nil); err != nil {
			return fmt.Errorf("RPM base %s archive inventory: %w", source.packages[i].Role, err)
		}
		record.Archive, err = inventory.finish()
		if err != nil {
			return err
		}
	}
	if err := validateNativeUpdatePair(&plan); err != nil {
		return err
	}
	if plan.SourceContract != nativeUpdateProtocol {
		return errors.New("RPM base preflight requires an authenticated cooperative source")
	}
	state, err := observeNativeRPMStateIn(ctx, source, scratch)
	if err != nil {
		return fmt.Errorf("RPM base preflight could not verify the signed pair, installed state and DNF4 selection in its confined snapshot: %w", err)
	}
	if err := source.revalidate(ctx); err != nil {
		return err
	}
	if err := inspect(&plan, state, lease); err != nil {
		return err
	}
	return source.revalidate(ctx)
}

func inspectNativeRPMBaseManifest(path, version string, keys map[string]ed25519.PublicKey) (record nativeUpdateArtifactRecord, result error) {
	bundle, err := openQualificationBundle(path, 0)
	if err != nil {
		return record, err
	}
	defer func() { result = errors.Join(result, bundle.Close()) }()
	manifest, err := readQualificationBundleFile(bundle, updateManifestAssetName, maxManifestBytes, 0)
	if err != nil {
		return record, err
	}
	signature, err := readQualificationBundleFile(bundle, updateManifestSignatureAssetName, maxSignatureAssetBytes, 0)
	if err != nil {
		return record, err
	}
	signed, err := verifySignedManifest(manifest, signature, version, keys)
	if err != nil {
		return record, err
	}
	target, err := nativeUpdateTarget(version, packageFormatRPM, baseNativePackageName)
	if err != nil {
		return record, err
	}
	artifact, err := signed.artifactFor(target)
	if err != nil {
		return record, err
	}
	if artifact.PackageName != baseNativePackageName {
		return record, errors.New("RPM base release must declare its package identity")
	}
	if err := validateQualificationBundleInventory(bundle, artifact.Filename); err != nil {
		return record, err
	}
	return nativeUpdateArtifactRecord{Version: version, Artifact: artifact, ManifestSHA256: apkTransitionDigest(manifest), SignatureSHA256: apkTransitionDigest(signature)}, nil
}

func classifyNativeRPMBasePreflight(ctx context.Context, plan *nativeUpdatePreparation, state *nativeRPMStateObservation) error {
	if plan == nil || plan.Format != packageFormatRPM || plan.PackageName != baseNativePackageName || plan.SourceContract != nativeUpdateProtocol {
		return errors.New("RPM base preflight lacks a cooperative source and candidate pair")
	}
	inputs := nativeObservationInputsForUpdate(plan)
	inputs.rpmState = state
	// This also compares the installed selected header to the authenticated
	// source and excludes a second product identity before considering effects.
	_, _, err := observeNativeRPMDatabase(ctx, inputs, false)
	return err
}
