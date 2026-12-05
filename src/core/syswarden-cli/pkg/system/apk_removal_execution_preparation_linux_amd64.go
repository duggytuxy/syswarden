//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"syscall"
)

// This is the same consumer's live preparation, not a reconstructed receipt.
// Every image descriptor and partial journal remains attached through failure.
// A restore attempt may already have restored execute bits even when its final
// receipt fails. Neither failed nor pending means that an image remains fenced.
type apkRemovalExecutionPreparation struct {
	owner                                               *apkRemovalExecutionPreparation
	consumers                                           *apkRemovalConsumerCustody
	intent                                              *apkRemovalPreparationIntent
	journal                                             *apkRemovalPreparationJournal
	managers                                            *apkRemovalPreparationManagers
	scope                                               apkRemovalPreparationScope
	scopeSHA256                                         string
	images                                              [3]*nativeExecutableFenceAttempt
	fencedReceipts, restoredReceipts                    [3]bool
	applied, restoreAttempted, restored, failed, closed bool
	result                                              error
	absentImages, retirementAttempted, exclusionEnded   bool
	noEffectAttempted, noEffect                         bool
	prefixCount                                         int
	prefixAttempted, prefixRestored                     bool
}

func (c *apkRemovalConsumerCustody) AssessPreparation(ctx context.Context, intent *apkRemovalPreparationIntent) (apkRemovalPreparationScope, error) {
	if c == nil {
		return apkRemovalPreparationScope{}, errors.New("APK preparation assessment has no original consumer owner")
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	if intent == nil || intent.record.Operation != "assess" {
		return apkRemovalPreparationScope{}, errors.New("APK preparation assessment requires its original assess invocation")
	}
	return c.assessPreparation(ctx, intent)
}

func (c *apkRemovalConsumerCustody) assessPreparation(ctx context.Context, intent *apkRemovalPreparationIntent) (apkRemovalPreparationScope, error) {
	var empty apkRemovalPreparationScope
	c.mu.Lock()
	unused := c.original() && c.preparation == nil && !c.closed && !c.failed
	c.mu.Unlock()
	if !unused {
		return empty, apkRemovalPreparationStageFailure("consumer-owner", errors.New("APK preparation assessment requires unused original consumer custody"))
	}
	if err := intent.validate(ctx, c); err != nil {
		return empty, apkRemovalPreparationStageFailure("intent", err)
	}
	images, err := observeAPKRemovalSourceConsumerImages(ctx, c.source)
	if err != nil {
		return empty, apkRemovalPreparationStageFailure("images", err)
	}
	c.mu.Lock()
	sameImages := images == c.images
	c.mu.Unlock()
	if !sameImages {
		return empty, apkRemovalPreparationStageFailure("image-bindings", errors.New("APK preparation assessment changed its original signed image bindings"))
	}
	if err := scanAPKRemovalConsumers(ctx, images); err != nil {
		return empty, apkRemovalPreparationStageFailure("consumer-scan", err)
	}
	services, err := captureAPKRemovalPreparationServices(ctx)
	if err != nil {
		return empty, apkRemovalPreparationStageFailure("services", err)
	}
	s := c.source
	scope := apkRemovalPreparationScope{
		Schema:  apkRemovalPreparationScopeSchema,
		Purpose: "temporary-execution-fence-and-exact-restoration",
		BootID:  s.boot, Selected: s.selected, SourceVersion: s.original.version,
		ManifestSHA256:  apkTransitionDigest(s.original.manifest),
		SignatureSHA256: apkTransitionDigest(s.original.signature),
		ArchiveSHA256:   s.original.artifact.SHA256,
		Runtime:         append([]apkRemovalRuntimeBinding(nil), s.inputs...),
		World:           c.kept.original.world, Database: c.kept.original.database,
		ActivationAbsence: c.absence.SHA256(), Services: *services,
		Images: []apkRemovalPreparationImage{
			{qualificationPackageCLIPath, images.CLI, images.CLI.Identity.Mode &^ 0111},
			{"opt/syswarden/bin/syswarden-tui", images.TUI, images.TUI.Identity.Mode &^ 0111},
			{nativeActivationCorePath, images.Core, images.Core.Identity.Mode &^ 0111},
		},
	}
	if _, _, err := scope.canonical(); err != nil {
		return empty, apkRemovalPreparationStageFailure("scope", err)
	}
	if err := intent.validate(ctx, c); err != nil {
		return empty, apkRemovalPreparationStageFailure("intent", err)
	}
	return scope, nil
}

func (c *apkRemovalConsumerCustody) ApplyPreparation(ctx context.Context, intent *apkRemovalPreparationIntent) (result error) {
	if c == nil {
		return errors.New("APK preparation apply has no original consumer owner")
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	scope, err := c.assessPreparation(ctx, intent)
	if err != nil {
		return err
	}
	// This refusal precedes claim, journal construction and any preparation
	// attachment. Unsupported manager restoration must not manufacture debt.
	if err := preflightAPKRemovalPreparationManagerRestoration(ctx, c, scope); err != nil {
		return err
	}
	if err := intent.claimApply(ctx, c, scope); err != nil {
		return err
	}
	raw, digest, err := scope.canonical()
	if err != nil {
		return err
	}
	p := &apkRemovalExecutionPreparation{consumers: c, intent: intent, scopeSHA256: digest}
	p.owner = p
	if err := decodeAPKTransitionJSON(raw, &p.scope); err != nil {
		return err
	}
	c.mu.Lock()
	if c.preparation != nil || !c.original() || c.failed || c.closed {
		c.mu.Unlock()
		return errors.New("APK preparation apply lost its unused original consumer claim")
	}
	c.preparation = p
	c.mu.Unlock()
	defer func() {
		if result != nil {
			c.mu.Lock()
			p.failed = true
			p.result = errors.Join(p.result, result)
			c.mu.Unlock()
		}
	}()
	p.journal, err = beginAPKRemovalPreparationJournal(ctx, c, intent, p.scope)
	if err != nil {
		return err
	}
	if err := c.AcquirePreparationManagers(ctx, intent, p.scope, p.journal); err != nil {
		return err
	}
	for index, image := range p.scope.Images {
		if err := p.validateStopped(ctx, c); err != nil {
			return err
		}
		attempt, err := prepareNativeExecutableFence(ctx, "/", image.Path, image.Original)
		c.mu.Lock()
		p.images[index] = attempt
		c.mu.Unlock()
		if err != nil {
			return err
		}
		if err := p.journal.AuthorizeFence(ctx, c, index, image.Original); err != nil {
			return err
		}
		if err := p.validateStopped(ctx, c); err != nil {
			return err
		}
		// Reobserve the exact original through its retained descriptor after
		// durable acknowledgment and immediately before our own mode effect.
		if _, err := p.journalImageObservation(ctx, c, index, "before-fence"); err != nil {
			return err
		}
		c.mu.Lock()
		err = attempt.commit(ctx)
		if attempt.committed {
			c.setPreparationImage(index, attempt.image.fenced)
		}
		c.mu.Unlock()
		if err != nil {
			return err
		}
		if err := p.journal.RecordFenced(ctx, c, index, attempt.image.fenced); err != nil {
			return err
		}
		c.mu.Lock()
		p.fencedReceipts[index] = true
		c.mu.Unlock()
	}
	if err := p.validateStopped(ctx, c); err != nil {
		return err
	}
	c.mu.Lock()
	images := c.images
	c.mu.Unlock()
	if err := scanAPKRemovalConsumers(ctx, images); err != nil {
		return err
	}
	c.mu.Lock()
	p.applied = true
	c.mu.Unlock()
	return nil
}

// The original preparation owner authorizes temporary fencing and exact
// restoration. Restoration finishes while the original native is still stopped
// and the supervisor can durably acknowledge each actual physical transition.
func (c *apkRemovalConsumerCustody) RestorePreparationBeforeAbort(ctx context.Context, intent *apkRemovalPreparationIntent) (result error) {
	if c == nil {
		return errors.New("APK preparation restoration has no original consumer owner")
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	c.mu.Lock()
	p := c.preparation
	c.mu.Unlock()
	if p == nil {
		return nil
	}
	if p.owner != p || p.intent != intent || p.consumers != c || p.closed {
		return errors.New("APK preparation restoration lacks its original retained preparation")
	}
	if p.absentImages {
		return c.restoreAbsentImagePreparation(ctx, p)
	}
	if p.journal != nil {
		if err := p.journal.DrainBeforeAbort(ctx, c); err != nil {
			return err
		}
	}
	c.mu.Lock()
	if p.restored {
		c.mu.Unlock()
		return nil
	}
	usable := !p.restoreAttempted && p.fencedReceipts == [3]bool{true, true, true}
	c.mu.Unlock()
	if !usable {
		return errors.New("APK preparation restoration refuses incomplete or previously attempted effects")
	}
	defer func() {
		if result != nil {
			c.mu.Lock()
			p.failed = true
			p.result = errors.Join(p.result, result)
			c.mu.Unlock()
		}
	}()
	if err := p.validateStopped(ctx, c); err != nil {
		return err
	}
	c.mu.Lock()
	p.restoreAttempted = true
	c.mu.Unlock()
	for index := len(p.images) - 1; index >= 0; index-- {
		image := p.images[index]
		if image == nil || !p.fencedReceipts[index] {
			return errors.New("APK preparation restoration lacks its settled original fence")
		}
		if err := p.journal.AuthorizeRestore(ctx, c, index, image.image.fenced); err != nil {
			return err
		}
		if err := p.validateStopped(ctx, c); err != nil {
			return err
		}
		c.mu.Lock()
		err := image.restore(ctx)
		if image.restored {
			c.setPreparationImage(index, image.image.fenced)
		}
		c.mu.Unlock()
		if err != nil {
			return err
		}
		if err := p.journal.RecordRestored(ctx, c, index, image.image.fenced); err != nil {
			return err
		}
		c.mu.Lock()
		p.restoredReceipts[index] = true
		c.mu.Unlock()
	}
	// Manager-name restoration and the final journal settlement are connected
	// through their original owner before normal abort/reaping may release us.
	if err := p.managers.RestoreBeforeAbort(ctx, c, p.journal); err != nil {
		return err
	}
	if err := p.journal.FinishRestoration(ctx, c); err != nil {
		return err
	}
	c.mu.Lock()
	p.restored = true
	c.mu.Unlock()
	return nil
}

// Caller holds c.mu. Physical observations never overwrite the approved scope.
func (c *apkRemovalConsumerCustody) setPreparationImage(index int, image nativeActivationRuntimeFile) {
	switch index {
	case 0:
		c.images.CLI = image
	case 1:
		c.images.TUI = image
	case 2:
		c.images.Core = image
	}
}

func (p *apkRemovalExecutionPreparation) validateStopped(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if p == nil || p.owner != p || p.consumers != c || c.preparation != p || p.intent == nil || p.journal == nil || p.managers == nil || p.closed {
		return errors.New("APK preparation lacks its original stopped owners")
	}
	if _, digest, err := p.scope.canonical(); err != nil || digest != p.scopeSHA256 {
		return errors.Join(errors.New("APK preparation approved scope changed"), err)
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return err
	}
	return p.managers.Revalidate(ctx)
}

// This finite descriptor observation is callable only by the same concrete
// journal under the serialized preparation operation. No image is reopened and
// no record is accepted in place of its actual original descriptor owner.
func (p *apkRemovalExecutionPreparation) journalImageObservation(ctx context.Context, c *apkRemovalConsumerCustody, index int, phase string) (nativeActivationRuntimeFile, error) {
	var empty nativeActivationRuntimeFile
	if p == nil || p.owner != p || p.consumers != c || c.preparation != p || p.intent == nil || p.journal == nil || p.closed || index < 0 || index >= len(p.images) || ctx == nil {
		return empty, errors.New("APK preparation image observation lacks its exact original owner")
	}
	a := p.images[index]
	if a == nil || !a.original() || a.image == nil || a.image.path != p.scope.Images[index].Path || a.image.original != p.scope.Images[index].Original {
		return empty, errors.New("APK preparation image observation cannot adopt another descriptor")
	}
	expected := a.image.fenced
	switch phase {
	case "before-fence":
		if a.commitAttempted || !a.leaseHeld {
			return empty, errors.New("APK preparation fence observation is not before its original effect")
		}
		if err := a.unbroken(ctx); err != nil {
			return empty, err
		}
		expected = a.image.original
	case "after-fence":
		if !a.committed || a.restoreAttempted {
			return empty, errors.New("APK preparation fence observation is incomplete")
		}
	case "before-restore":
		if !p.fencedReceipts[index] || !a.committed || a.restoreAttempted {
			return empty, errors.New("APK preparation restore observation lacks its settled fence")
		}
	case "after-restore":
		if !a.restored || !a.restoreAttempted || !a.restoreApplied || !a.restoreSynced {
			return empty, errors.New("APK preparation restore observation is incomplete")
		}
	default:
		return empty, errors.New("APK preparation image observation has an unknown phase")
	}
	actual, err := historicalNativeFile(a.image.file)
	if err != nil || actual != expected {
		return empty, errors.Join(errors.New("APK preparation physical descriptor differs from its exact observed phase"), err)
	}
	named, err := a.image.root.Lstat(a.image.path)
	if err != nil {
		return empty, err
	}
	stat, ok := named.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(stat) != actual.Identity {
		return empty, errors.New("APK preparation original image name changed")
	}
	return actual, ctx.Err()
}

// Caller holds c.mu; no observation opens an image while a write lease exists.
func (p *apkRemovalExecutionPreparation) hasTemporaryLease() bool {
	if p == nil {
		return false
	}
	for _, image := range p.images {
		if image != nil && image.leaseHeld {
			return true
		}
	}
	return false
}

// Caller holds preparationMu and c.mu after the actual original family has
// reaped. No unresolved effect, journal tail or manager name is discarded.
func (p *apkRemovalExecutionPreparation) closeAfterReaping(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if p == nil {
		return nil
	}
	if p.owner != p || p.consumers != c || c.preparation != p {
		return errors.New("copied APK preparation cannot close original effect custody")
	}
	if p.absentImages {
		return p.closeAbsentImagesAfterReaping(ctx, c)
	}
	if p.closed {
		return p.result
	}
	if !p.restored || p.journal == nil || p.managers == nil {
		return errors.New("APK preparation retains unresolved physical effects or namespace debt")
	}
	if err := p.managers.CloseAfterReaping(ctx, c); err != nil {
		return err
	}
	if err := p.journal.CloseAfterReaping(ctx, c); err != nil {
		return err
	}
	var result error
	for _, image := range p.images {
		result = errors.Join(result, image.close())
	}
	p.closed = true
	p.result = errors.Join(p.result, result)
	return p.result
}
