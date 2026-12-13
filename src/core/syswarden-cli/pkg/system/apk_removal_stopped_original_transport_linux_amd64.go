//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
)

const apkRemovalStoppedOriginalOfferSchema = "syswarden-apk-removal-stopped-original-offer/v1"
const apkRemovalStoppedOriginalExchangeSchema = "syswarden-apk-removal-stopped-original-exchange/v1"

type apkRemovalStoppedOriginalOffer struct {
	Schema             string                    `json:"schema"`
	Challenge          string                    `json:"challenge"`
	BootstrapChallenge string                    `json:"bootstrap_challenge"`
	StopChallenge      string                    `json:"stop_challenge"`
	Keeper             apkNativeProcess          `json:"keeper"`
	Supervisor         apkNativeProcess          `json:"supervisor"`
	Native             apkNativeProcess          `json:"native"`
	StopSequence       uint64                    `json:"stop_sequence"`
	Binding            apkRemovalSnapshotBinding `json:"binding"`
	SnapshotSHA256     string                    `json:"snapshot_sha256"`
	SnapshotIdentity   apkTransitionIdentity     `json:"snapshot_identity"`
}

type apkRemovalStoppedOriginalExchange struct {
	Schema      string `json:"schema"`
	Operation   string `json:"operation"`
	OfferSHA256 string `json:"offer_sha256"`
	Challenge   string `json:"challenge"`
}

// Only the original guarded supervisor receives this reference. The immutable
// file is retained even after a later refusal until actual family reaping. It
// grants no native resume, gate publication, manager action or recovery power.
type apkRemovalSupervisorOriginal struct {
	owner                  *apkRemovalSupervisorOriginal
	bootstrap              *apkRemovalGuardedSupervisorBootstrap
	stop                   *apkRemovalFamilyLockStop
	snapshot               *os.File
	offer                  apkRemovalStoppedOriginalOffer
	offerDigest, challenge string
	retained, closed       bool
}

// The actual installed keeper path invokes this after RetainOriginalSnapshot.
// Each attempt is consumed before I/O. A failure never retries the exchange or
// drops the keeper's original sealed descriptor or continuously held native OFD.
func (c *apkRemovalKeeperStoppedLock) SendOriginalSnapshot(ctx context.Context) error {
	if c == nil || ctx == nil {
		return errors.New("APK original transfer requires the actual keeper and context")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK original transfer requires a finite deadline")
	}
	c.mu.Lock()
	if c.owner != c || c.original == nil || !c.original.ready || c.original.owner != c || c.original.consumers == nil {
		c.mu.Unlock()
		return errors.New("APK original transfer has no original sealed snapshot owner")
	}
	consumers := c.original.consumers
	c.mu.Unlock()
	if err := consumers.Revalidate(ctx); err != nil {
		return err
	}
	if err := c.sendOriginalSnapshot(ctx); err != nil {
		return err
	}
	if err := consumers.Revalidate(ctx); err != nil {
		c.mu.Lock()
		c.failed = true
		c.mu.Unlock()
		return err
	}
	return nil
}

func (c *apkRemovalKeeperStoppedLock) sendOriginalSnapshot(ctx context.Context) (result error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.original
	if c.owner != c || o == nil || o.owner != c || !o.ready || o.transferAttempted || c.failed || c.closed || !c.sent {
		return errors.New("APK original sealed transfer is one-shot and original-owner only")
	}
	o.transferAttempted = true
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	if _, err := c.revalidate(ctx); err != nil {
		return err
	}
	identity, err := attestAPKRemovalSnapshotFile(o.snapshot)
	if err != nil {
		return err
	}
	nonce, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	offer := apkRemovalStoppedOriginalOffer{Schema: apkRemovalStoppedOriginalOfferSchema, Challenge: nonce, BootstrapChallenge: c.launch.challenge, StopChallenge: c.offer.Challenge, Keeper: c.launch.keeper, Supervisor: c.offer.Supervisor, Native: c.offer.Native, StopSequence: c.offer.StopSequence, Binding: o.binding, SnapshotSHA256: o.digest, SnapshotIdentity: apkTransitionStat(&identity)}
	raw, err := apkExecutionJSON(offer)
	if err != nil {
		return err
	}
	digest := apkTransitionDigest(raw)
	if err := sendAPKRemovalDispatchPacket(ctx, c.launch.socket, raw, nil); err != nil {
		return err
	}
	challenge, err := receiveAPKRemovalOriginalExchange(ctx, c.launch.socket, c.supervisorHandle, c.launch.supervisor, "challenge", digest, "")
	if err != nil {
		return err
	}
	if _, err := c.revalidate(ctx); err != nil {
		return err
	}
	if err := attestAPKRemovalTransportedOriginal(o.snapshot, offer); err != nil {
		return err
	}
	delivery := apkRemovalStoppedOriginalExchange{apkRemovalStoppedOriginalExchangeSchema, "deliver", digest, challenge}
	raw, err = apkExecutionJSON(delivery)
	if err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, c.launch.socket, raw, []*os.File{o.snapshot}); err != nil {
		return err
	}
	if _, err := receiveAPKRemovalOriginalExchange(ctx, c.launch.socket, c.supervisorHandle, c.launch.supervisor, "retained", digest, challenge); err != nil {
		return err
	}
	if _, err := c.revalidate(ctx); err != nil {
		return err
	}
	o.transferred = true
	return nil
}

func receiveAPKRemovalOriginalExchange(ctx context.Context, socket, handle *os.File, peer apkNativeProcess, operation, digest, challenge string) (string, error) {
	received, err := receiveAPKRemovalDispatchPacket(ctx, socket, peer, handle, 0)
	if err != nil {
		return "", err
	}
	var packet apkRemovalStoppedOriginalExchange
	err = decodeAPKTransitionJSON(received.raw, &packet)
	raw, canonicalErr := apkExecutionJSON(packet)
	closeErr := received.Close()
	if err != nil || canonicalErr != nil || closeErr != nil || !bytes.Equal(raw, received.raw) || packet.Schema != apkRemovalStoppedOriginalExchangeSchema || packet.Operation != operation || packet.OfferSHA256 != digest || !validSHA256(packet.Challenge) || challenge != "" && packet.Challenge != challenge {
		return "", errors.Join(errors.New("APK original snapshot exchange differs from its live role session"), err, canonicalErr, closeErr)
	}
	return packet.Challenge, nil
}

func sendAPKRemovalOriginalExchange(ctx context.Context, socket *os.File, operation, digest, challenge string) error {
	raw, err := apkExecutionJSON(apkRemovalStoppedOriginalExchange{apkRemovalStoppedOriginalExchangeSchema, operation, digest, challenge})
	if err != nil {
		return err
	}
	return sendAPKRemovalDispatchPacket(ctx, socket, raw, nil)
}

// The existing abort control remains accepted with its original schema and no
// descriptors. An optional new offer cannot replace that control or resume work.
func receiveAPKRemovalGuardedOriginalOrAbort(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop) (bool, error) {
	if b == nil || b.owner != b || b.original != nil || stop == nil || stop.state == nil || stop.state.owner != stop || stop.family == nil || stop.boundary == nil || stop.supervisor != b.supervisor {
		return false, errors.New("APK original snapshot receiver lacks its actual original supervisor stop")
	}
	if err := b.check(ctx); err != nil {
		return false, err
	}
	if _, err := stop.family.originalNativeLockStop(ctx, stop); err != nil {
		return false, err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, b.socket, b.keeper, b.keeperHandle, 0)
	if err != nil {
		return false, err
	}
	raw := bytes.Clone(received.raw)
	if err := received.Close(); err != nil {
		return false, err
	}
	var abort apkRemovalGuardedControl
	if decodeAPKTransitionJSON(raw, &abort) == nil {
		canonical, err := apkExecutionJSON(abort)
		if err == nil && bytes.Equal(canonical, raw) && abort.Schema == apkRemovalGuardedControlSchema && abort.Operation == "abort" && abort.Challenge == b.packet.Challenge && abort.Supervisor == b.supervisor {
			return true, nil
		}
		return false, errors.New("APK original supervisor abort differs from its original role session")
	}
	r := &apkRemovalSupervisorOriginal{bootstrap: b, stop: stop}
	r.owner = r
	b.original = r
	if err := decodeAPKTransitionJSON(raw, &r.offer); err != nil {
		return false, err
	}
	canonical, err := apkExecutionJSON(r.offer)
	if err != nil || !bytes.Equal(canonical, raw) {
		return false, errors.Join(errors.New("APK original snapshot offer is noncanonical"), err)
	}
	r.offerDigest = apkTransitionDigest(raw)
	if err := r.checkOffer(ctx); err != nil {
		return false, err
	}
	r.challenge, err = apkRemovalDispatchChallenge()
	if err != nil {
		return false, err
	}
	if err := sendAPKRemovalOriginalExchange(ctx, b.socket, "challenge", r.offerDigest, r.challenge); err != nil {
		return false, err
	}
	delivery, err := receiveAPKRemovalDispatchPacket(ctx, b.socket, b.keeper, b.keeperHandle, 1)
	if err != nil {
		return false, err
	}
	// Take the original received reference before parsing. Partial failures retain
	// it on bootstrap and the actual role closes it only after whole-family reap.
	r.snapshot, delivery.files = delivery.files[0], nil
	var packet apkRemovalStoppedOriginalExchange
	err = decodeAPKTransitionJSON(delivery.raw, &packet)
	canonical, canonicalErr := apkExecutionJSON(packet)
	closeErr := delivery.Close()
	if err != nil || canonicalErr != nil || closeErr != nil || !bytes.Equal(canonical, delivery.raw) || packet.Schema != apkRemovalStoppedOriginalExchangeSchema || packet.Operation != "deliver" || packet.OfferSHA256 != r.offerDigest || packet.Challenge != r.challenge {
		return false, errors.Join(errors.New("APK original sealed delivery differs from the supervisor challenge"), err, canonicalErr, closeErr)
	}
	if err := r.checkOffer(ctx); err != nil {
		return false, err
	}
	if err := attestAPKRemovalTransportedOriginal(r.snapshot, r.offer); err != nil {
		return false, err
	}
	if _, err := stop.family.originalNativeLockStop(ctx, stop); err != nil {
		return false, err
	}
	if err := b.check(ctx); err != nil {
		return false, err
	}
	r.retained = true
	if err := sendAPKRemovalOriginalExchange(ctx, b.socket, "retained", r.offerDigest, r.challenge); err != nil {
		return false, err
	}
	if b.preparation != nil {
		return serveAPKRemovalPreparation(ctx, b, stop)
	}
	// A retained original changes no native control permission. The sole next
	// operation in this increment is the existing authenticated abort.
	operation, err := receiveAPKRemovalGuardedControl(ctx, b.socket, b.keeperHandle, b.keeper, b.supervisor, b.packet.Challenge)
	if err != nil || operation != "abort" {
		return false, errors.Join(errors.New("APK guarded supervisor supports only original abort after sealed retention"), err)
	}
	return true, nil
}

func (r *apkRemovalSupervisorOriginal) checkOffer(ctx context.Context) error {
	if r == nil || r.owner != r || r.bootstrap == nil || r.bootstrap.original != r || r.stop == nil || r.stop.state == nil || r.stop.state.owner != r.stop || r.closed {
		return errors.New("APK original sealed receiver lost its original owners")
	}
	b, s, p := r.bootstrap, r.stop, r.offer
	if err := b.check(ctx); err != nil {
		return err
	}
	if err := b.nativePreparationPhase(ctx, s); err != nil {
		return err
	}
	if p.Schema != apkRemovalStoppedOriginalOfferSchema || !validSHA256(p.Challenge) || p.BootstrapChallenge != b.packet.Challenge || p.StopChallenge != s.state.challenge || p.Keeper != b.keeper || p.Supervisor != b.supervisor || p.Native != s.native || p.StopSequence != s.sequence || p.Binding.Selected != b.packet.Selected || p.Binding.BootID != s.boot || p.Binding.PID != s.supervisor.PID || p.Binding.StartTicks != s.supervisor.Start || p.Binding.CLISHA256 != b.packet.Source.SHA256 || !validSHA256(p.SnapshotSHA256) {
		return errors.New("APK sealed original offer differs from its actual original native stop")
	}
	return validateAPKRemovalSnapshotBinding(p.Binding)
}

// This proves only that the received descriptor is the exact original sealed
// anonymous file described by its authenticated keeper. No host reread or
// resealing can substitute for transport of that actual original reference.
func attestAPKRemovalTransportedOriginal(file *os.File, offer apkRemovalStoppedOriginalOffer) error {
	identity, err := attestAPKRemovalSnapshotFile(file)
	if err != nil || apkTransitionStat(&identity) != offer.SnapshotIdentity {
		return errors.Join(errors.New("APK transported original snapshot identity differs"), err)
	}
	if _, err := readAPKRemovalOriginalSnapshot(file, offer.SnapshotSHA256, offer.Binding); err != nil {
		return err
	}
	after, err := attestAPKRemovalSnapshotFile(file)
	if err != nil || apkTransitionStat(&after) != apkTransitionStat(&identity) {
		return errors.Join(errors.New("APK transported original snapshot changed during inspection"), err)
	}
	return nil
}

func (r *apkRemovalSupervisorOriginal) CloseAfterReaping(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if r.owner != r || r.bootstrap == nil || r.bootstrap.original != r || r.stop == nil || r.stop.state == nil || r.stop.state.owner != r.stop || r.stop.family == nil {
		return errors.New("APK sealed original copy cannot close supervisor custody")
	}
	if r.closed {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("APK sealed original closure requires a fresh live context")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK sealed original closure requires a finite deadline")
	}
	family := r.stop.family
	select {
	case <-family.done:
	default:
		return errors.New("APK sealed original reference precedes family reaping")
	}
	if !family.final.Record.CleanupComplete || !family.final.Record.OriginalGroupsReaped || !family.final.Record.WaitChildrenExhausted {
		return errors.New("APK sealed original reference retains incomplete family cleanup")
	}
	reaped, err := apkRemovalOriginalProcessReaped(ctx, r.stop.handle)
	if err != nil || !reaped {
		return errors.Join(errors.New("APK sealed original native is not actually reaped"), err)
	}
	r.closed = true
	if r.snapshot != nil {
		file := r.snapshot
		r.snapshot = nil
		return file.Close()
	}
	return nil
}
