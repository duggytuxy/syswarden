//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"runtime"
	"time"
)

func activeAPKOperator(ctx context.Context, nft func(context.Context) (string, error)) (apkTransitionServices, map[string]ed25519.PublicKey, error) {
	empty := apkTransitionServices{}
	if ctx == nil || nft == nil || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || !IsAlpine() {
		return empty, nil, errors.New("active APK preservation requires root Linux AMD64 Alpine and an independent firewall observer")
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	identity, err := preflightActiveAPKUpdate(ctx)
	if err != nil {
		return empty, nil, err
	}
	if identity.manager != "apk" || !validNativeProductPackageName(identity.name) {
		return empty, nil, errors.New("active update requires one exact installed APK product identity")
	}
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return empty, nil, err
	}
	services := productionAPKTransitionServices()
	services.policy = captureAPKActivePolicy
	services.activation = func(check context.Context, candidate authenticatedAPKCandidate) (apkTransitionActivation, error) {
		return captureNativeActivationBindingWith(check, candidate, productionActiveNativeBindingServices(nft))
	}
	return services, keys, nil
}

// PrepareActiveAPKUpdate retains signed candidate bytes and immutable original
// protection for review. It cannot dispatch a native package manager, restart
// services or infer candidate execution rights from the existing TOML approval.
func PrepareActiveAPKUpdate(ctx context.Context, bundle, version string, nft func(context.Context) (string, error)) error {
	return prepareActiveAPKUpdate(ctx, bundle, version, nil, nft)
}

// PrepareActiveAPKUpdateWithSource explicitly authenticates the historical source
// independently of the candidate. It never invents source publication authority.
func PrepareActiveAPKUpdateWithSource(ctx context.Context, bundle, version, sourceBundle, sourceVersion string, nft func(context.Context) (string, error)) error {
	if bundle == "" || version == "" || sourceBundle == "" || sourceVersion != "v4.10.4" {
		return errors.New("historical APK preparation requires protected candidate and exact 4.10.4 source bundles")
	}
	return prepareActiveAPKUpdate(ctx, bundle, version, &apkHistoricalSourceRequest{sourceBundle, sourceVersion}, nft)
}

func prepareActiveAPKUpdate(ctx context.Context, bundle, version string, source *apkHistoricalSourceRequest, nft func(context.Context) (string, error)) error {
	if (bundle == "") != (version == "") {
		return errors.New("offline active preparation requires both bundle and candidate version")
	}
	services, _, err := activeAPKOperator(ctx, nft)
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
		return prepareAPKTransitionWithAppliedCustody(check, candidate, holdNativeAppliedApproval,
			func(check context.Context, candidate authenticatedAPKCandidate) error {
				return prepareAPKTransition(check, candidate, services)
			})
	}
	u.nativeMode = nativeUpdateActiveAPKPreparation
	u.preflightNativeIdentity = preflightActiveAPKUpdate
	if bundle != "" {
		return u.runQualificationBundle(ctx, bundle, version)
	}
	return u.run(ctx)
}

// ReviewActiveAPKUpdate records preparation review and returns a distinct
// execution proposal. The original daemon remains the preservation target;
// candidate runtime activation is explicitly pending even after installation.
func ReviewActiveAPKUpdate(ctx context.Context, digest string, nft func(context.Context) (string, error)) (*APKTransitionExecutionReview, error) {
	if !validSHA256(digest) {
		return nil, errors.New("active preparation review requires an exact SHA-256")
	}
	services, keys, err := activeAPKOperator(ctx, nft)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return reviewAPKPreservationTransitionExecution(bounded, digest, keys, attestInstalledQualificationVersion, services, productionAPKActiveCustodyServices(nft), true)
}

type APKActiveUpdateResult struct {
	ExecutionSHA256          string
	RuntimeActivationPending bool
}

// ApplyActiveAPKUpdate replaces only the reviewed native payload. It proves the
// original running core and protection survived the exact transaction and its
// independent terminal closure. It does not report candidate runtime activation.
func ApplyActiveAPKUpdate(ctx context.Context, digest string, nft func(context.Context) (string, error)) (*APKActiveUpdateResult, error) {
	if !validSHA256(digest) {
		return nil, errors.New("active execution approval requires an exact SHA-256")
	}
	services, keys, err := activeAPKOperator(ctx, nft)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, packageInstallationTimeout)
	defer cancel()
	preparation, err := readAPKExecutionPreparation(services.root, digest)
	if err != nil {
		return nil, err
	}
	run := func(check context.Context, preparation, execution string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, factory apkExecutionBoundaryFactory) error {
		return executeAPKTransitionWith(check, preparation, execution, keys, attest, services, factory, apkExecutionServices{})
	}
	if err := executeAPKPreservationTransitionWith(bounded, preparation, digest, keys, attestInstalledQualificationVersion, services, productionAPKActiveCustodyServices(nft), run, true); err != nil {
		return nil, err
	}
	return &APKActiveUpdateResult{ExecutionSHA256: digest, RuntimeActivationPending: true}, nil
}

type APKActiveRecoveryReview struct {
	SourceRestoration        bool
	SHA256                   string
	Record                   []byte
	RuntimeActivationPending bool
}

// RecoverActiveAPKUpdate can close a positively witnessed installed payload
// after its original coordinator exited. It never replays APK or starts a new
// daemon. A separately approved recovery digest is required for final closure.
func RecoverActiveAPKUpdate(ctx context.Context, digest, approval string, nft func(context.Context) (string, error)) (*APKActiveRecoveryReview, error) {
	if !validSHA256(digest) || approval != "" && !validSHA256(approval) {
		return nil, errors.New("active recovery requires exact execution and recovery digests")
	}
	services, keys, err := activeAPKOperator(ctx, nft)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if raw, handled, err := recoverAPKPreExclusion(bounded, digest, approval, keys, attestInstalledQualificationVersion, services, productionAPKActiveCustodyServices(nft), true); err != nil {
		return nil, err
	} else if handled {
		return &APKActiveRecoveryReview{SHA256: apkTransitionDigest(raw), Record: raw, SourceRestoration: true}, nil
	}
	if raw, handled, err := recoverAPKHistoricalSource(bounded, digest, approval, keys, attestInstalledQualificationVersion, services, productionAPKActiveCustodyServices(nft), true); err != nil {
		return nil, err
	} else if handled {
		return &APKActiveRecoveryReview{SHA256: apkTransitionDigest(raw), Record: raw, SourceRestoration: true, RuntimeActivationPending: false}, nil
	}
	open := func(check context.Context, prepared *verifiedPreparedAPKTransition, execution string) (*apkInactiveCustody, error) {
		return openAPKPreservationRecoveryCustody(check, prepared, execution, productionAPKActiveCustodyServices(nft), attestAPKInactiveRecoveryProcess, true)
	}
	raw, err := recoverAPKPreservationTransition(bounded, digest, approval, keys, attestInstalledQualificationVersion, services, open, true)
	if err != nil {
		return nil, err
	}
	return &APKActiveRecoveryReview{SHA256: apkTransitionDigest(raw), Record: raw, RuntimeActivationPending: true}, nil
}
