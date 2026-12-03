//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// This branch has a distinct reviewed purpose. Service absence is an
// observation, never manager custody; this branch creates or deletes no
// service-manager namespace entry.
func (c *apkRemovalConsumerCustody) AssessAbsentImagePreparation(ctx context.Context, intent *apkRemovalPreparationIntent) (apkRemovalPreparationScope, error) {
	if c == nil || intent == nil || intent.record.Operation != "assess" {
		return apkRemovalPreparationScope{}, errors.New("APK absent-image assessment requires its original assess invocation")
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	return c.assessAbsentImagePreparation(ctx, intent)
}

func (c *apkRemovalConsumerCustody) assessAbsentImagePreparation(ctx context.Context, intent *apkRemovalPreparationIntent) (apkRemovalPreparationScope, error) {
	scope, err := c.assessPreparation(ctx, intent)
	if err != nil {
		return apkRemovalPreparationScope{}, err
	}
	scope.Purpose, scope.Schema, scope.NativeResume = apkRemovalFirstHookPurpose, apkRemovalFirstHookScopeSchema, true
	scope.FirstHook, err = captureAPKRemovalFirstHookScope(ctx, scope.Selected.PackageName)
	if err != nil {
		return apkRemovalPreparationScope{}, err
	}
	if err := intent.validate(ctx, c); err != nil {
		return apkRemovalPreparationScope{}, err
	}
	_, _, err = scope.canonical()
	return scope, err
}

// Refuse before claim or journal construction unless the complete original
// supervisor retirement writer is available. An immutable archive reader or
// approved digest cannot satisfy that live prerequisite.
func (c *apkRemovalConsumerCustody) ApplyAbsentImagePreparation(ctx context.Context, intent *apkRemovalPreparationIntent) (result error) {
	if c == nil {
		return errors.New("APK absent-image apply has no original consumer custody")
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	scope, err := c.assessAbsentImagePreparation(ctx, intent)
	if err != nil {
		return err
	}
	if err := intent.refuseMismatchedAssessedScope(ctx, c, scope); err != nil {
		return err
	}
	if err := preflightAPKAbsentImageRetirement(ctx, c, scope); err != nil {
		return err
	}
	if err := intent.claimApply(ctx, c, scope); err != nil {
		return err
	}
	if err := checkAPKRemovalPreparationWork(intent.record); err != nil {
		return err
	}
	raw, digest, err := scope.canonical()
	if err != nil {
		return err
	}
	p := &apkRemovalExecutionPreparation{consumers: c, intent: intent, scopeSHA256: digest, absentImages: true}
	p.owner = p
	if err := decodeAPKTransitionJSON(raw, &p.scope); err != nil {
		return err
	}
	c.mu.Lock()
	if c.preparation != nil || !c.original() || c.failed || c.closed {
		c.mu.Unlock()
		return errors.New("APK absent-image preparation lost its original unused consumer claim")
	}
	c.preparation = p
	c.mu.Unlock()
	defer func() { p.retainAbsentFailure(c, result) }()
	p.journal, err = beginAPKRemovalPreparationJournal(ctx, c, intent, p.scope)
	if err != nil {
		return err
	}
	// Every fixed original image must be excluded before the first chmod.
	// Running installed mappings refuse O_RDWR/lease acquisition. The later
	// process scan still rejects every installed or deleted reader and UID.
	for index, image := range p.scope.Images {
		if err := p.validateAbsentStopped(ctx, c, false); err != nil {
			return err
		}
		a, err := prepareNativeExecutableFence(ctx, "/", image.Path, image.Original)
		c.mu.Lock()
		p.images[index] = a
		c.mu.Unlock()
		if err != nil {
			return err
		}
		if err := a.selectRetainedLease(ctx); err != nil {
			return err
		}
	}
	if err := p.validateAbsentStopped(ctx, c, true); err != nil {
		return err
	}
	if err := p.scanRetainedConsumers(ctx, c); err != nil {
		return err
	}
	for index, image := range p.scope.Images {
		// Cutover happens between complete fence units. Once the exact durable
		// intent is admitted, finish its effect and receipt under live custody.
		if err := checkAPKRemovalPreparationWork(intent.record); err != nil {
			return err
		}
		if err := p.validateAbsentStopped(ctx, c, true); err != nil {
			return err
		}
		if err := p.journal.AuthorizeFence(ctx, c, index, image.Original); err != nil {
			return err
		}
		if err := p.validateAbsentStopped(ctx, c, true); err != nil {
			return err
		}
		if _, err := p.journalImageObservation(ctx, c, index, "before-fence"); err != nil {
			return err
		}
		a := p.images[index]
		if err := a.commitRetainingLease(ctx); err != nil {
			return err
		}
		c.mu.Lock()
		c.setPreparationImage(index, a.image.fenced)
		c.mu.Unlock()
		if err := p.validateImageLeases(ctx, c); err != nil {
			return err
		}
		if err := p.journal.RecordFenced(ctx, c, index, a.image.fenced); err != nil {
			return err
		}
		p.fencedReceipts[index] = true
		if err := p.validateImageLeases(ctx, c); err != nil {
			return err
		}
	}
	if err := p.validateAbsentStopped(ctx, c, true); err != nil {
		return err
	}
	if err := p.scanRetainedConsumers(ctx, c); err != nil {
		return err
	}
	p.applied = true
	return nil
}

func (p *apkRemovalExecutionPreparation) retainAbsentFailure(c *apkRemovalConsumerCustody, failure error) {
	if failure != nil && p != nil && p.owner == p && p.consumers == c && c.preparation == p {
		c.mu.Lock()
		p.failed = true
		p.result = errors.Join(p.result, failure)
		c.mu.Unlock()
	}
}

func (p *apkRemovalExecutionPreparation) originalAbsent(c *apkRemovalConsumerCustody) bool {
	return p != nil && p.owner == p && p.consumers == c && c != nil && c.preparation == p && p.absentImages && p.managers == nil && apkRemovalImageOnlyPurpose(p.scope.Purpose) && p.intent != nil && p.journal != nil && !p.closed
}

// The journal calls this under the same serialized preparation operation.
// No image is opened, no lease is reacquired and no consumer scan is called.
func (p *apkRemovalExecutionPreparation) validateAcquiredImageLeases(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if !p.originalAbsent(c) || ctx == nil || len(p.scope.Images) != len(p.images) {
		return errors.New("APK absent-image lease observation lacks its original preparation")
	}
	for index, a := range p.images {
		if a == nil {
			continue
		}
		if !a.original() || a.image.path != p.scope.Images[index].Path || a.image.original != p.scope.Images[index].Original {
			return errors.New("APK absent-image lease belongs to another original image")
		}
		if err := a.unbrokenRetainedLease(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (p *apkRemovalExecutionPreparation) validateImageLeases(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if !p.originalAbsent(c) {
		return errors.New("APK absent-image exclusion lacks its original preparation")
	}
	for _, a := range p.images {
		if a == nil {
			return errors.New("APK absent-image exclusion requires all three original leases")
		}
	}
	return p.validateAcquiredImageLeases(ctx, c)
}

func (p *apkRemovalExecutionPreparation) validateAbsentStopped(ctx context.Context, c *apkRemovalConsumerCustody, complete bool) error {
	if !p.originalAbsent(c) || p.failed || p.retirementAttempted || p.exclusionEnded {
		return errors.New("APK absent-image preparation is failed, retired or lacks original stopped custody")
	}
	if _, digest, err := p.scope.canonical(); err != nil || digest != p.scopeSHA256 {
		return errors.Join(errors.New("APK absent-image approved effect scope changed"), err)
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return err
	}
	if err := p.validateAcquiredImageLeases(ctx, c); err != nil {
		return err
	}
	var avoid [3]apkTransitionIdentity
	for index, image := range p.scope.Images {
		avoid[index] = image.Original.Identity
	}
	services, err := captureAPKRemovalPreparationServicesAvoidingImages(ctx, avoid)
	if err != nil || services == nil || !reflect.DeepEqual(*services, p.scope.Services) {
		return errors.Join(errors.New("APK absent-image service observations changed; administrator state is preserved"), err)
	}
	if complete {
		return p.validateImageLeases(ctx, c)
	}
	return p.validateAcquiredImageLeases(ctx, c)
}

func (p *apkRemovalExecutionPreparation) scanRetainedConsumers(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if err := p.validateImageLeases(ctx, c); err != nil {
		return err
	}
	scanner := productionFirewallRemovalProcessScanner()
	scanner.openRoot = func(name string) (*os.Root, error) {
		if name != "/proc" {
			return nil, errors.New("APK retained consumer process source is not kernel procfs")
		}
		return openAPKRemovalFamilyProc()
	}
	c.mu.Lock()
	images := c.images
	c.mu.Unlock()
	if err := scanner.scanRemovalConsumersWithImages(ctx, images, &p.images); err != nil {
		return err
	}
	return p.validateImageLeases(ctx, c)
}

// Caller holds preparationMu. Only the same stopped generation can restore;
// partial or unknown effects cannot acquire new permission through cleanup.
func (c *apkRemovalConsumerCustody) restoreAbsentImagePreparation(ctx context.Context, p *apkRemovalExecutionPreparation) (result error) {
	if !p.originalAbsent(c) {
		return errors.New("APK absent-image restoration lacks its original retained owner")
	}
	defer func() { p.retainAbsentFailure(c, result) }()
	if p.exclusionEnded {
		return p.result
	}
	drainErr := p.journal.DrainBeforeAbort(ctx, c)
	if p.noEffectAttempted || !p.applied && p.fencedReceipts == [3]bool{} {
		// The separate journal path still requires exactly the settled initial
		// intent. A stored transport error is retained, never cleared here.
		p.retainAbsentFailure(c, drainErr)
		return errors.Join(drainErr, c.finishAbsentNoEffect(ctx, p))
	}
	if drainErr != nil {
		return drainErr
	}
	if p.prefixAttempted || !p.applied && p.fencedReceipts != [3]bool{} {
		return c.restoreSettledAbsentPrefix(ctx, p)
	}
	if p.retirementAttempted {
		return p.observeAbsentRetirement(ctx, c)
	}
	if p.restoreAttempted || !p.applied || p.fencedReceipts != [3]bool{true, true, true} {
		return errors.New("APK absent-image restoration refuses partial or repeated effects")
	}
	if err := p.validateAbsentStopped(ctx, c, true); err != nil {
		return err
	}
	p.restoreAttempted = true
	for index := len(p.images) - 1; index >= 0; index-- {
		a := p.images[index]
		if err := p.journal.AuthorizeRestore(ctx, c, index, a.image.fenced); err != nil {
			return err
		}
		if err := p.validateAbsentStopped(ctx, c, true); err != nil {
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
		if err := p.journal.RecordRestored(ctx, c, index, a.image.fenced); err != nil {
			return err
		}
		p.restoredReceipts[index] = true
		if err := p.validateImageLeases(ctx, c); err != nil {
			return err
		}
	}
	if err := p.validateAbsentStopped(ctx, c, true); err != nil {
		return err
	}
	if err := p.scanRetainedConsumers(ctx, c); err != nil {
		return err
	}
	if err := p.journal.FinishRestoration(ctx, c); err != nil {
		return err
	}
	p.restored = true
	if err := p.validateImageLeases(ctx, c); err != nil {
		return apkRemovalPreparationStageFailure("retirement-preflight", err)
	}
	p.retirementAttempted = true
	if err := p.journal.RetireTerminal(ctx, c); err != nil {
		return err
	}
	return apkRemovalPreparationStageFailure("retirement-post-ack", p.observeAbsentRetirement(ctx, c))
}

// This observes only the original retirement response. It cannot retry an
// image effect or turn a pending/unacknowledged retirement into settled debt.
func (p *apkRemovalExecutionPreparation) observeAbsentRetirement(ctx context.Context, c *apkRemovalConsumerCustody) error {
	disposition, err := p.journal.retirementDisposition(c, p)
	if err != nil || disposition != apkRemovalRetirementAcknowledged {
		return errors.Join(errors.New("APK absent-image retirement remains pending or unacknowledged"), err)
	}
	if p.failed {
		return errors.Join(errors.New("APK retired preparation does not establish continuous image custody"), p.result)
	}
	if err := p.validateImageLeases(ctx, c); err != nil {
		return err
	}
	if err := p.intent.validate(ctx, c); err != nil {
		return err
	}
	if err := p.validateImageLeases(ctx, c); err != nil {
		return err
	}
	p.exclusionEnded = true
	return nil
}

// Actual family reaping is checked by the original consumer and journal.
// A proven retired operation can close descriptors while still reporting a
// failed final custody check. It performs no mode change or service operation.
func (p *apkRemovalExecutionPreparation) closeAbsentImagesAfterReaping(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if p.closed {
		return p.result
	}
	if p.scope.Purpose == apkRemovalFirstHookPurpose && c.firstHook != nil && c.firstHook.cleaned && (p.failed || !p.restored || !p.exclusionEnded) {
		return p.closeFirstHookDebtAfterReaping(ctx, c)
	}
	if !p.originalAbsent(c) || !(p.noEffect && p.journal.noEffectAcknowledged(c, p)) && !(p.prefixRestored && p.journal.prefixTerminalAcknowledged(c, p)) && (!p.restored || p.restoredReceipts != [3]bool{true, true, true}) {
		return errors.New("APK absent-image closure retains unsettled physical restoration")
	}
	disposition, err := p.journal.retirementDisposition(c, p)
	if err != nil || disposition != apkRemovalRetirementAcknowledged {
		return errors.Join(errors.New("APK absent-image closure retains unknown or unacknowledged retirement debt"), err)
	}
	if err := p.journal.CloseAfterReaping(ctx, c); err != nil {
		return err
	}
	for _, image := range p.images {
		if image != nil {
			p.result = errors.Join(p.result, image.close())
		}
	}
	p.closed = true
	return p.result
}
