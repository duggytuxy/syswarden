//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"syswarden-cli/config"
)

// This prospective owner connects an actually received keeper handoff to the
// existing startup, original-source and manager owners. It has no original
// actionable journal publisher, hook acknowledgment, complete consumer guard or recovery method.
// A public dispatcher still needs those separate admission/lifetime contracts.
type apkRemovalPretransactionManager struct {
	mu                        sync.Mutex
	preparation               *apkRemovalDormantPreparation
	startup                   *apkRemovalStartupCustody
	absence                   *config.ActivationAbsence
	absenceAttempted          bool
	inputs                    []apkRemovalRuntimeBinding
	store                     *apkRemovalStore
	producer                  *apkRemovalArchivalProducer
	producerState             *apkRemovalArchivalProducerState
	receiptPath               string
	attempted, failed, closed bool
}

// Call immediately after receiveAPKRemovalKeeperHandoff, before discarding its
// original received descriptors. This duplicates retained resources; successful
// construction never takes the caller's original handles or snapshot. The
// token is one-shot even when later source validation refuses preparation.
func prepareAPKRemovalPretransactionManager(ctx context.Context, host string, handoff *apkRemovalKeeperHandoff, keeperHandle *os.File, keeper apkNativeProcess, plan apkRemovalBarrierPlan, snapshot *os.File, inputs []apkRemovalRuntimeBinding, original *authenticatedAPKCandidate) (_ *apkRemovalPretransactionManager, result error) {
	if ctx == nil || ctx.Err() != nil || original == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || keeper.ParentPID != os.Getpid() {
		return nil, errors.New("APK manager preparation requires authenticated originals and its live outside observer")
	}
	digest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		return nil, err
	}
	helper, received, err := claimAPKRemovalManagerHandoff(handoff, keeper, digest)
	if err != nil {
		return nil, err
	}
	o := &apkRemovalPretransactionManager{inputs: append([]apkRemovalRuntimeBinding(nil), inputs...)}
	o.producerState = &apkRemovalArchivalProducerState{owner: o}
	defer func() {
		if result != nil {
			// No manager acquisition or receipt creation occurs in construction.
			result = errors.Join(result, o.closeReferences())
		}
	}()
	o.startup, err = inspectAPKRemovalStartup(ctx, host, o.inputs)
	if err != nil {
		return nil, err
	}
	if err := attestAPKRemovalPretransactionStartup(host, plan, o.inputs, o.startup); err != nil {
		return nil, err
	}
	handles := append([]*os.File{keeperHandle}, received...)
	o.preparation, err = captureAPKRemovalDormantPreparation(ctx, host, plan, snapshot, keeper, helper, handles, original)
	if err != nil {
		return nil, err
	}
	if err := o.Revalidate(ctx); err != nil {
		return nil, err
	}
	return o, nil
}

func claimAPKRemovalManagerHandoff(handoff *apkRemovalKeeperHandoff, keeper apkNativeProcess, digest string) (apkNativeProcess, []*os.File, error) {
	refused := errors.New("APK manager preparation requires the unused actual original keeper handoff")
	if handoff == nil || handoff.preparation == nil {
		return apkNativeProcess{}, nil, refused
	}
	claim := handoff.preparation
	claim.mu.Lock()
	defer claim.mu.Unlock()
	if claim.used {
		return apkNativeProcess{}, nil, refused
	}
	claim.used = true
	if claim.planSHA256 != digest || claim.keeper != keeper || claim.helper != handoff.Helper || len(handoff.Handles) != 3 || handoff.PacketBytes <= 0 || int(handoff.Credentials.Pid) != keeper.PID || int(handoff.Credentials.Uid) != os.Geteuid() || int(handoff.Credentials.Gid) != os.Getegid() {
		return apkNativeProcess{}, nil, refused
	}
	for i, received := range claim.handles {
		if received == nil || received != handoff.Handles[i] {
			return apkNativeProcess{}, nil, errors.New("APK manager preparation received descriptor objects changed")
		}
	}
	return claim.helper, append([]*os.File(nil), claim.handles[:]...), nil
}

func (o *apkRemovalPretransactionManager) check(ctx context.Context) error {
	if o == nil || ctx == nil || o.closed || o.failed || o.preparation == nil || o.startup == nil || o.attempted && o.store == nil || o.absenceAttempted && o.absence == nil {
		return errors.New("APK pretransaction manager preparation is unavailable or refused")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.absence != nil {
		if err := o.absence.Revalidate(ctx); err != nil {
			return err
		}
	}
	p := o.preparation
	if p.roles == nil {
		return errors.New("APK pretransaction manager lost original roles")
	}
	if err := attestAPKRemovalPretransactionStartup(p.host, p.roles.plan, o.inputs, o.startup); err != nil {
		return err
	}
	if o.store != nil {
		if err := o.store.Revalidate(ctx); err != nil {
			return err
		}
	}
	if err := o.startup.Revalidate(ctx); err != nil {
		return err
	}
	if err := p.observePretransactionInputs(ctx, o.inputs); err != nil {
		return err
	}
	if err := p.RevalidateSources(ctx); err != nil {
		return err
	}
	if o.producer != nil {
		if err := o.producer.check(ctx, true); err != nil {
			return err
		}
	}
	// Archive/payload hashing must not leave startup or live custody stale.
	// Recheck only those owners here, without another full source hash sweep.
	if err := o.startup.Revalidate(ctx); err != nil {
		return err
	}
	if o.store != nil {
		if err := o.store.Revalidate(ctx); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.failed {
		return errors.New("APK pretransaction manager original preparation was lost")
	}
	record, _, _, err := p.decode()
	if err != nil {
		return err
	}
	if err := p.checkRoles(ctx, record); err != nil {
		return err
	}
	if p.manager != nil {
		if err := p.manager.Revalidate(ctx); err != nil {
			return err
		}
	}
	if o.absence != nil {
		if err := o.absence.Revalidate(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (o *apkRemovalPretransactionManager) Revalidate(ctx context.Context) (result error) {
	if o == nil {
		return errors.New("APK pretransaction manager preparation is absent")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		if result != nil {
			o.failed = true
		}
	}()
	return o.check(ctx)
}

// The directory name is a namespace distinction, not an original journal.
// Every retained entry already gates startup/mutation through the existing
// removal-debt contract. Never adopt or overwrite prior/partial evidence.
func claimAPKRemovalManagerAttempt(ctx context.Context, host, candidateSHA256 string) (_ *apkRemovalStore, receiptPath string, result error) {
	if !validSHA256(candidateSHA256) {
		return nil, "", errors.New("APK manager attempt requires exact candidate bytes")
	}
	s, err := openAPKRemovalStore(ctx, host, true)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	if err := s.claimEmpty(ctx); err != nil {
		return nil, "", err
	}
	return s, filepath.Join(s.paths[3], "manager-"+candidateSHA256), nil
}

// AcquireManager owns manager-mutex acquisition: exact intent precedes creation
// of both manager names. Partial failures retain debt and permanently refuse this
// preparation. The caller must still reap original roles before releasing the
// preparation. Existing manager acquisition may already close a failed lease.
func (o *apkRemovalPretransactionManager) AcquireManager(ctx context.Context) (result error) {
	if o == nil {
		return errors.New("APK pretransaction manager preparation is absent")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		if result != nil {
			o.failed = true
		}
	}()
	if o.attempted {
		return errors.New("APK pretransaction manager acquisition is one-shot")
	}
	if err := o.check(ctx); err != nil {
		return err
	}
	o.attempted = true
	var err error
	o.store, o.receiptPath, err = claimAPKRemovalManagerAttempt(ctx, o.preparation.host, o.preparation.recordSHA256)
	if err != nil {
		return err
	}
	if err := o.preparation.AcquireManagerRetained(ctx, o.receiptPath); err != nil {
		return err
	}
	return o.check(ctx)
}

// These copies remain evidence-only after refusal or CloseAfterReaping. The
// next dispatcher must independently retain the binding, including its final
// release tail. This adapter does not fabricate that external persistence.
func (o *apkRemovalPretransactionManager) Evidence() (record, host, dormant []byte, receiptPath string, binding apkRemovalManagerReceiptBinding, debt apkRemovalManagerCustodyRecord) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.preparation == nil {
		return
	}
	record, host, dormant = o.preparation.SourceEvidence()
	return record, host, dormant, o.receiptPath, o.preparation.ManagerReceiptBinding(), o.preparation.ManagerDebt()
}

// This proves only reaping of the four retained original roles. The separate
// traced-family owner must independently close its full ledger; these pidfds
// never stand in for descendant containment or complete consumer exclusion.
// Cancellation does not release live manager custody. Use a fresh bounded
// cleanup context after actually reaping the originals, even after refusal.
func (o *apkRemovalPretransactionManager) CloseAfterReaping(ctx context.Context) error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	if ctx == nil || o.preparation == nil || o.preparation.roles == nil || len(o.preparation.roles.handles) != 4 {
		return errors.New("APK manager closure lacks retained original roles")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, handle := range o.preparation.roles.handles {
		done, err := apkRemovalOriginalProcessReaped(ctx, handle)
		if err != nil || !done {
			return errors.Join(errors.New("APK manager custody cannot close before original-role reaping"), err)
		}
	}
	return o.closeReferences()
}

func (o *apkRemovalPretransactionManager) closeReferences() error {
	o.closed = true
	var err error
	if o.preparation != nil {
		err = errors.Join(err, o.preparation.Close())
	}
	if o.startup != nil {
		err = errors.Join(err, o.startup.Close())
	}
	if o.producer != nil {
		err = errors.Join(err, o.producer.Close())
	}
	if o.store != nil {
		err = errors.Join(err, o.store.Close())
	}
	if o.absence != nil {
		err = errors.Join(err, o.absence.Close())
	}
	return err
}
