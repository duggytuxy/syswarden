//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"reflect"
)

// Mechanics-only finite observation. It never supplies journal or effect
// authority. All reads use actual retained descriptors and metadata-only names.
func observeAPKSettledPrefixImages(ctx context.Context, scanner firewallRemovalProcessScanner, images [3]*nativeExecutableFenceAttempt, originals [3]nativeActivationRuntimeFile, count, index int, phase string) ([3]nativeActivationRuntimeFile, error) {
	var actual [3]nativeActivationRuntimeFile
	if ctx == nil || count < 1 || count > 3 || (phase != "begin" && phase != "terminal" && phase != "before-restore" && phase != "after-restore") || (phase == "begin" || phase == "terminal") && index != -1 || (phase == "before-restore" || phase == "after-restore") && (index < 0 || index >= count) {
		return actual, errors.New("APK prefix observation is outside its exact settled phase")
	}
	paths := [3]string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath}
	names := [3]string{scanner.cliPath, scanner.tuiPath, scanner.corePath}
	for i, a := range images {
		if !a.original() || a.image.path != paths[i] || a.image.original != originals[i] || !a.retainingLease || a.physicalErr != nil {
			return actual, errors.New("APK prefix observation lost an original selected image")
		}
		if err := a.unbrokenRetainedLease(ctx); err != nil {
			return actual, err
		}
		expected := originals[i]
		if i >= count {
			if a.commitAttempted || a.retainedCommitStarted || a.committed || a.modeApplied || a.modeSynced || a.restoreAttempted || a.restoreApplied || a.restoreSynced || a.restored || a.image.fenced != (nativeActivationRuntimeFile{}) {
				return actual, errors.New("APK prefix recovery refuses an attempted suffix effect")
			}
		} else {
			if !a.commitAttempted || !a.retainedCommitStarted || !a.committed || !a.modeApplied || !a.modeSynced {
				return actual, errors.New("APK prefix recovery refuses an unsettled fence effect")
			}
			restored := phase == "terminal" || phase == "before-restore" && i > index || phase == "after-restore" && i >= index
			if restored {
				if !a.restoreAttempted || !a.restoreApplied || !a.restoreSynced || !a.restored {
					return actual, errors.New("APK prefix recovery refuses an unsettled physical restoration")
				}
			} else if a.restoreAttempted || a.restoreApplied || a.restoreSynced || a.restored {
				return actual, errors.New("APK prefix recovery cannot repeat or adopt a restoration")
			}
			expected = a.image.fenced
			mode := originals[i].Identity.Mode &^ 0111
			if restored {
				mode = originals[i].Identity.Mode
			}
			normalized := expected
			normalized.Identity.Mode = originals[i].Identity.Mode
			normalized.Identity.ChangedSec = originals[i].Identity.ChangedSec
			normalized.Identity.ChangedNS = originals[i].Identity.ChangedNS
			if expected.Identity.Mode != mode || normalized != originals[i] || a.physical != expected {
				return actual, errors.New("APK prefix physical image changed outside its exact permission effect")
			}
		}
		if _, err := scanner.removalConsumerRetainedImage(ctx, names[i], expected, a, i); err != nil {
			return actual, err
		}
		actual[i] = expected
	}
	for _, a := range images {
		if err := a.unbrokenRetainedLease(ctx); err != nil {
			return actual, err
		}
	}
	return actual, ctx.Err()
}

// The journal calls this only under the original serialized preparation.
// Sticky original failure is preserved; this separate phase admits only an
// exactly settled prefix, never an interrupted chmod, sync or receipt.
func (p *apkRemovalExecutionPreparation) journalPrefixObservation(ctx context.Context, c *apkRemovalConsumerCustody, index int, phase string) (int, [3]nativeActivationRuntimeFile, error) {
	var empty [3]nativeActivationRuntimeFile
	if !p.originalAbsent(c) || ctx == nil || p.noEffectAttempted || p.noEffect || p.applied || p.restored || p.exclusionEnded || len(p.scope.Images) != 3 {
		return 0, empty, errors.New("APK prefix recovery lacks its original partial preparation")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, empty, errors.New("APK prefix recovery requires a finite original approval")
	}
	count := 0
	for count < len(p.fencedReceipts) && p.fencedReceipts[count] {
		count++
	}
	if count < 1 || count > 3 {
		return 0, empty, errors.New("APK prefix recovery requires one to three exactly settled fences")
	}
	for i := count; i < len(p.fencedReceipts); i++ {
		if p.fencedReceipts[i] || p.restoredReceipts[i] {
			return 0, empty, errors.New("APK prefix recovery refuses noncontiguous effect receipts")
		}
	}
	if phase == "begin" {
		if p.restoreAttempted || p.prefixRestored || p.retirementAttempted || p.restoredReceipts != [3]bool{} || p.prefixCount != 0 && p.prefixCount != count {
			return 0, empty, errors.New("APK prefix beginning cannot adopt a prior restoration")
		}
	} else if !p.prefixAttempted || !p.restoreAttempted || p.prefixCount != count {
		return 0, empty, errors.New("APK prefix restoration lacks its original acknowledged count")
	}
	for i := 0; i < count; i++ {
		want := phase == "terminal" || (phase == "before-restore" || phase == "after-restore") && i > index
		if p.restoredReceipts[i] != want {
			return 0, empty, errors.New("APK prefix restored receipts differ from the exact reverse phase")
		}
	}
	if _, digest, err := p.scope.canonical(); err != nil || digest != p.scopeSHA256 {
		return 0, empty, errors.Join(errors.New("APK prefix recovery original scope changed"), err)
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return 0, empty, err
	}
	var originals [3]nativeActivationRuntimeFile
	var avoid [3]apkTransitionIdentity
	for i, image := range p.scope.Images {
		originals[i], avoid[i] = image.Original, image.Original.Identity
	}
	actual, err := observeAPKSettledPrefixImages(ctx, productionFirewallRemovalProcessScanner(), p.images, originals, count, index, phase)
	if err != nil {
		return 0, empty, err
	}
	services, err := captureAPKRemovalPreparationServicesAvoidingImages(ctx, avoid)
	if err != nil || services == nil || !reflect.DeepEqual(*services, p.scope.Services) {
		return 0, empty, errors.Join(errors.New("APK prefix service observation changed; administrator state is preserved"), err)
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return 0, empty, err
	}
	if err := p.validateImageLeases(ctx, c); err != nil {
		return 0, empty, err
	}
	return count, actual, ctx.Err()
}

func (c *apkRemovalConsumerCustody) restoreSettledAbsentPrefix(ctx context.Context, p *apkRemovalExecutionPreparation) error {
	if !p.originalAbsent(c) || p.noEffectAttempted || p.noEffect {
		return errors.New("APK prefix restoration cannot adopt another cleanup profile")
	}
	if !p.prefixAttempted {
		p.prefixAttempted = true
		if err := p.journal.BeginPrefixRecovery(ctx, c); err != nil {
			return err
		}
	}
	count, err := p.journal.prefixAcknowledged(c, p)
	if err != nil || count < 1 || count > 3 {
		return errors.Join(errors.New("APK prefix beginning remains unacknowledged"), err)
	}
	if p.prefixCount != 0 && p.prefixCount != count {
		return errors.New("APK prefix acknowledgment changed its original count")
	}
	p.prefixCount = count
	if p.retirementAttempted {
		return p.observePrefixRetirement(ctx, c)
	}
	if p.restoreAttempted {
		if !p.journal.prefixTerminalAcknowledged(c, p) {
			return errors.New("APK prefix recovery retains an incomplete restoration attempt")
		}
		p.prefixRestored = true
	} else {
		if _, _, err := p.journalPrefixObservation(ctx, c, -1, "begin"); err != nil {
			return err
		}
		p.restoreAttempted = true
		for index := count - 1; index >= 0; index-- {
			a := p.images[index]
			if err := p.journal.AuthorizePrefixRestore(ctx, c, index, a.image.fenced); err != nil {
				return err
			}
			if _, _, err := p.journalPrefixObservation(ctx, c, index, "before-restore"); err != nil {
				return err
			}
			if err := a.restoreRetainingLease(ctx); err != nil {
				return err
			}
			c.mu.Lock()
			c.setPreparationImage(index, a.image.fenced)
			c.mu.Unlock()
			if err := p.validateImageLeases(ctx, c); err != nil {
				return err
			}
			if err := p.journal.RecordPrefixRestored(ctx, c, index, a.image.fenced); err != nil {
				return err
			}
			p.restoredReceipts[index] = true
			if err := p.validateImageLeases(ctx, c); err != nil {
				return err
			}
		}
		if err := p.journal.FinishPrefixRecovery(ctx, c); err != nil {
			return err
		}
		if !p.journal.prefixTerminalAcknowledged(c, p) {
			return errors.New("APK prefix terminal remains unacknowledged")
		}
		p.prefixRestored = true
	}
	if _, _, err := p.journalPrefixObservation(ctx, c, -1, "terminal"); err != nil {
		return err
	}
	p.retirementAttempted = true
	if err := p.journal.RetireTerminal(ctx, c); err != nil {
		return err
	}
	return p.observePrefixRetirement(ctx, c)
}

func (p *apkRemovalExecutionPreparation) observePrefixRetirement(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if !p.prefixRestored || !p.journal.prefixTerminalAcknowledged(c, p) {
		return errors.New("APK prefix retirement lacks its original terminal acknowledgment")
	}
	disposition, err := p.journal.retirementDisposition(c, p)
	if err != nil || disposition != apkRemovalRetirementAcknowledged {
		return errors.Join(errors.New("APK prefix retirement remains pending or unacknowledged"), err)
	}
	if _, _, err := p.journalPrefixObservation(ctx, c, -1, "terminal"); err != nil {
		return err
	}
	p.exclusionEnded = true
	return p.result
}
