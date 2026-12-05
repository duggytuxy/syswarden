//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Explicit inactive operations never fall back from an active-policy failure.
// The caller supplies the product's independent read-only nftables observer.
// Production roots, signature keys, native manager and executable observers are
// fixed here; operator arguments select only protected plan digests or a bundle.
func inactiveAPKOperator(ctx context.Context, nft func(context.Context) (string, error)) (apkTransitionServices, map[string]ed25519.PublicKey, error) {
	empty := apkTransitionServices{}
	if ctx == nil || nft == nil || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || !IsAlpine() {
		return empty, nil, errors.New("inactive APK update requires root on Linux AMD64 Alpine and an independent firewall observer")
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	identity, err := preflightInactiveAPKUpdate(ctx)
	if err != nil {
		return empty, nil, err
	}
	if identity.manager != "apk" || !validNativeProductPackageName(identity.name) {
		return empty, nil, errors.New("inactive update requires one exact installed APK product identity")
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return empty, nil, err
	}
	services := productionAPKTransitionServices()
	services.policy = captureAPKInactivePolicy
	services.activation = func(check context.Context, candidate authenticatedAPKCandidate) (apkTransitionActivation, error) {
		return captureNativeActivationBindingWith(check, candidate, productionInactiveNativeBindingServices(nft))
	}
	return services, keys, nil
}

// PrepareInactiveAPKUpdate authenticates and retains a candidate for review.
// Even an unexpected successful preparer cannot enter the updater's installer.
// Neither dependency installation nor runtime activation is permitted here.
func PrepareInactiveAPKUpdate(ctx context.Context, bundle, version string, nft func(context.Context) (string, error)) error {
	return prepareInactiveAPKUpdate(ctx, bundle, version, nil, nft)
}

// PrepareInactiveAPKUpdateWithSource explicitly authenticates the historical source
// independently of the candidate. It never invents source publication authority.
func PrepareInactiveAPKUpdateWithSource(ctx context.Context, bundle, version, sourceBundle, sourceVersion string, nft func(context.Context) (string, error)) error {
	if bundle == "" || version == "" || sourceBundle == "" || sourceVersion != "v4.10.4" {
		return errors.New("historical APK preparation requires protected candidate and exact 4.10.4 source bundles")
	}
	return prepareInactiveAPKUpdate(ctx, bundle, version, &apkHistoricalSourceRequest{sourceBundle, sourceVersion}, nft)
}

func prepareInactiveAPKUpdate(ctx context.Context, bundle, version string, source *apkHistoricalSourceRequest, nft func(context.Context) (string, error)) error {
	if (bundle == "") != (version == "") {
		return errors.New("offline inactive preparation requires both bundle and candidate version")
	}
	services, _, err := inactiveAPKOperator(ctx, nft)
	if err != nil {
		return err
	}
	services.historicalSource = source
	var u *updater
	if bundle != "" {
		u, err = newQualificationUpdater()
	} else {
		u, err = newProductionUpdater()
	}
	if err != nil {
		return err
	}
	u.prepareAPKTransition = func(check context.Context, candidate authenticatedAPKCandidate) error {
		err := prepareAPKTransition(check, candidate, services)
		if err == nil {
			return errors.New("inactive preparation returned without a separate execution review; native installation refused")
		}
		return err
	}
	// The preparation-only mode admits either exact APK identity, but has an
	// independent execution refusal even if a future preparer returns nil.
	u.nativeMode = nativeUpdateInactiveAPKPreparation
	u.preflightNativeIdentity = preflightInactiveAPKUpdate
	if bundle != "" {
		return u.runQualificationBundle(ctx, bundle, version)
	}
	return u.run(ctx)
}

// ReviewInactiveAPKUpdate records preparation review, then returns the distinct
// execution proposal. It neither dispatches APK nor reports update completion.
func ReviewInactiveAPKUpdate(ctx context.Context, digest string, nft func(context.Context) (string, error)) (*APKTransitionExecutionReview, error) {
	if !validSHA256(digest) {
		return nil, errors.New("inactive preparation review requires an exact SHA-256")
	}
	services, keys, err := inactiveAPKOperator(ctx, nft)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return reviewAPKPreservationTransitionExecution(bounded, digest, keys, attestInstalledQualificationVersion, services, productionAPKInactiveCustodyServices(nft), false)
}

func readAPKExecutionPreparation(root, digest string) (preparation string, result error) {
	if !validSHA256(digest) {
		return "", errors.New("APK execution requires an exact SHA-256")
	}
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(root, "execution-"+digest))
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(directory)) }()
	raw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return "", err
	}
	var plan apkExecutionPlan
	if apkTransitionDigest(raw) != digest || decodeAPKTransitionJSON(raw, &plan) != nil || plan.Schema != apkExecutionSchema || plan.ProductAccepted || !validSHA256(plan.PreparationSHA256) {
		return "", errors.New("APK execution proposal changed or is invalid")
	}
	return plan.PreparationSHA256, nil
}

// ApplyInactiveAPKUpdate is the sole explicit execution step. The coordinator
// independently reopens and verifies the exact original preparation and plan.
// Reading the plan reference cannot adopt another file or grant native effects.
func ApplyInactiveAPKUpdate(ctx context.Context, digest string, nft func(context.Context) (string, error)) error {
	if !validSHA256(digest) {
		return errors.New("inactive execution approval requires an exact SHA-256")
	}
	services, keys, err := inactiveAPKOperator(ctx, nft)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, packageInstallationTimeout)
	defer cancel()
	preparation, err := readAPKExecutionPreparation(services.root, digest)
	if err != nil {
		return err
	}
	return executeAPKInactiveTransition(bounded, preparation, digest, keys, attestInstalledQualificationVersion, services, productionAPKInactiveCustodyServices(nft))
}

type APKInactiveRecoveryReview struct {
	SourceRestoration bool
	SHA256            string
	Record            []byte
}

// RecoverInactiveAPKUpdate reviews a positively witnessed result by default.
// Only an additional exact recovery-review digest authorizes terminal closure.
// Incomplete native execution stays unresolved; this operation never reruns APK.
func RecoverInactiveAPKUpdate(ctx context.Context, digest, approval string, nft func(context.Context) (string, error)) (*APKInactiveRecoveryReview, error) {
	if !validSHA256(digest) || approval != "" && !validSHA256(approval) {
		return nil, errors.New("inactive recovery requires exact execution and recovery digests")
	}
	services, keys, err := inactiveAPKOperator(ctx, nft)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if raw, handled, err := recoverAPKPreExclusion(bounded, digest, approval, keys, attestInstalledQualificationVersion, services, productionAPKInactiveCustodyServices(nft), false); err != nil {
		return nil, err
	} else if handled {
		return &APKInactiveRecoveryReview{SHA256: apkTransitionDigest(raw), Record: raw, SourceRestoration: true}, nil
	}
	if raw, handled, err := recoverAPKHistoricalSource(bounded, digest, approval, keys, attestInstalledQualificationVersion, services, productionAPKInactiveCustodyServices(nft), false); err != nil {
		return nil, err
	} else if handled {
		return &APKInactiveRecoveryReview{SHA256: apkTransitionDigest(raw), Record: raw, SourceRestoration: true}, nil
	}
	raw, err := recoverAPKInactiveTransition(bounded, digest, approval, keys, attestInstalledQualificationVersion, services, productionAPKInactiveRecoveryOwner(nft))
	if err != nil {
		return nil, err
	}
	return &APKInactiveRecoveryReview{SHA256: apkTransitionDigest(raw), Record: raw}, nil
}
