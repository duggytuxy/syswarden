//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
)

// This is a read-only observation, not an exclusion or approval issuer. A
// failed acquisition may retain a writable descriptor without ever acquiring
// a lease. That state is observed explicitly and is never called excluded.
func observeAPKNoEffectImage(ctx context.Context, host, name string, expected nativeActivationRuntimeFile, a *nativeExecutableFenceAttempt) (nativeActivationRuntimeFile, error) {
	var empty nativeActivationRuntimeFile
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || !fixedNativeExecutableFencePath(name) || !validSHA256(expected.SHA256) {
		return empty, errors.New("APK no-effect image observation lacks its exact bounded source")
	}
	if a != nil {
		if !a.original() || a.image.path != name || a.image.original != expected || a.commitAttempted || a.committed || a.modeApplied || a.modeSynced || a.restoreAttempted || a.restoreApplied || a.restoreSynced || a.restored || a.retainedCommitStarted || a.leaseFailure != nil || a.physicalErr != nil || a.image.fenced != (nativeActivationRuntimeFile{}) {
			return empty, errors.New("APK no-effect observation refuses any attempted or ambiguous image effect")
		}
		if err := validateAPKNoEffectLease(ctx, a); err != nil {
			return empty, err
		}
		if a.image.file != nil {
			actual, err := historicalNativeFile(a.image.file)
			if err != nil || actual != expected {
				return empty, errors.Join(errors.New("APK no-effect retained image changed"), err)
			}
			bound, err := a.image.root.Lstat(name)
			if err != nil {
				return empty, err
			}
			named, err := os.Lstat(filepath.Join(host, name))
			if err != nil {
				return empty, err
			}
			for _, info := range []os.FileInfo{bound, named} {
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || apkTransitionStat(st) != expected.Identity {
					return empty, errors.New("APK no-effect image name differs from its original descriptor")
				}
			}
			return actual, validateAPKNoEffectLease(ctx, a)
		}
	}
	// No descriptor or lease was acquired for this slot. The existing signed
	// member observer uses protected ancestry, O_NOFOLLOW and O_NONBLOCK.
	member := apkTransitionMember{Stream: "apk-data", Path: name, Mode: 0750, Size: expected.Identity.Size, SHA256: expected.SHA256}
	actual, err := observeAPKRemovalConsumerImageAt(host, member, expected.Identity.UID, expected.Identity.GID, false)
	if err != nil || actual != expected {
		return empty, errors.Join(errors.New("APK no-effect unopened image changed"), err)
	}
	return actual, ctx.Err()
}

func validateAPKNoEffectLease(ctx context.Context, a *nativeExecutableFenceAttempt) error {
	if !a.original() || ctx == nil || a.leaseFailure != nil {
		return errors.New("APK no-effect observation lost its original image attempt")
	}
	if a.retainingLease {
		return a.unbrokenRetainedLease(ctx)
	}
	// The historical pre-selection check can consume a break notification.
	// A lease acquired but never selected is therefore conservatively refused.
	if a.leaseHeld {
		return errors.New("APK no-effect observation cannot adopt an unselected acquired lease")
	}
	if a.image.file != nil {
		kind, err := unix.FcntlInt(a.image.file.Fd(), unix.F_GETLEASE, 0)
		if err != nil || kind != unix.F_UNLCK {
			return errors.Join(errors.New("APK no-effect failed acquisition has unexpected kernel lease state"), err)
		}
	}
	return ctx.Err()
}

// Called only under c.preparationMu. This distinct read-only path preserves
// p.failed and never permits a later mode change. The journal independently
// requires the exact initial receipt and untouched supervisor effect state.
func (p *apkRemovalExecutionPreparation) journalNoEffectObservation(ctx context.Context, c *apkRemovalConsumerCustody) ([3]nativeActivationRuntimeFile, error) {
	var images [3]nativeActivationRuntimeFile
	if !p.originalAbsent(c) || ctx == nil || p.applied || p.restoreAttempted || p.restored || p.exclusionEnded || p.fencedReceipts != [3]bool{} || p.restoredReceipts != [3]bool{} || len(p.scope.Images) != len(images) {
		return images, errors.New("APK no-effect reconciliation refuses partial physical effects")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return images, errors.New("APK no-effect reconciliation requires a finite deadline")
	}
	if _, digest, err := p.scope.canonical(); err != nil || digest != p.scopeSHA256 {
		return images, errors.Join(errors.New("APK no-effect original scope changed"), err)
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return images, err
	}
	for _, a := range p.images {
		if a != nil {
			if err := validateAPKNoEffectLease(ctx, a); err != nil {
				return images, err
			}
		}
	}
	for index, image := range p.scope.Images {
		actual, err := observeAPKNoEffectImage(ctx, "/", image.Path, image.Original, p.images[index])
		if err != nil {
			return images, err
		}
		images[index] = actual
	}
	var avoid [3]apkTransitionIdentity
	for index, image := range p.scope.Images {
		avoid[index] = image.Original.Identity
	}
	services, err := captureAPKRemovalPreparationServicesAvoidingImages(ctx, avoid)
	if err != nil || services == nil || !reflect.DeepEqual(*services, p.scope.Services) {
		return images, errors.Join(errors.New("APK no-effect service observation changed; administrator state is preserved"), err)
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return images, err
	}
	for _, a := range p.images {
		if a != nil {
			if err := validateAPKNoEffectLease(ctx, a); err != nil {
				return images, err
			}
		}
	}
	return images, ctx.Err()
}

// No mode is restored here. Only a distinct original no-effect receipt and
// retirement acknowledgment can settle a preparation which never attempted a
// chmod. The original operation still returns its original failure.
func (c *apkRemovalConsumerCustody) finishAbsentNoEffect(ctx context.Context, p *apkRemovalExecutionPreparation) error {
	if _, err := p.journalNoEffectObservation(ctx, c); err != nil {
		return err
	}
	var result error
	if !p.noEffectAttempted {
		p.noEffectAttempted = true
		result = p.journal.FinishNoEffect(ctx, c)
		p.retainAbsentFailure(c, result)
	}
	if !p.journal.noEffectAcknowledged(c, p) {
		return errors.Join(result, errors.New("APK no-effect terminal remains unsettled"))
	}
	p.noEffect = true
	if _, err := p.journalNoEffectObservation(ctx, c); err != nil {
		return errors.Join(result, err)
	}
	if !p.retirementAttempted {
		p.retirementAttempted = true
		err := p.journal.RetireTerminal(ctx, c)
		p.retainAbsentFailure(c, err)
		result = errors.Join(result, err)
	}
	disposition, err := p.journal.retirementDisposition(c, p)
	if err != nil || disposition != apkRemovalRetirementAcknowledged {
		return errors.Join(result, errors.New("APK no-effect retirement remains pending or unacknowledged"), err)
	}
	if _, err := p.journalNoEffectObservation(ctx, c); err != nil {
		return errors.Join(result, err)
	}
	// For this no-effect outcome the field marks terminal phase completion.
	// It does not claim that unopened or failed-acquisition images were excluded.
	p.exclusionEnded = true
	return errors.Join(p.result, result)
}
