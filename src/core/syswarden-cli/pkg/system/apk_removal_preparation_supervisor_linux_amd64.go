//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
)

func validAPKRemovalPreparationGuardedBootstrap(p apkRemovalGuardedBootstrapPacket) bool {
	if p.Preparation == nil {
		return p.Schema == apkRemovalGuardedBootstrapSchema
	}
	r := *p.Preparation
	return p.Schema == apkRemovalPreparationGuardedBootstrapSchema && validateAPKRemovalPreparationRecord(r) == nil &&
		r.BootID == p.BootID && r.Selected == p.Selected && r.CLISHA256 == p.Source.SHA256
}

func (b *apkRemovalGuardedSupervisorBootstrap) claimPreparationStore(ctx context.Context, store *apkRemovalPreparationStore) error {
	if b == nil || b.owner != b || b.closed || b.preparation == nil || b.preparationStoreAttempted || b.preparationStore != nil || store == nil {
		return errors.New("APK preparation store claim is original-supervisor and one-shot only")
	}
	b.preparationStoreAttempted, b.preparationStore = true, store
	if err := validateAPKRemovalPreparationRecord(*b.preparation); err != nil {
		return err
	}
	if b.original == nil || !b.original.retained || b.original.closed || b.original.bootstrap != b {
		return errors.New("APK preparation store requires the original retained installed snapshot")
	}
	return b.check(ctx)
}

// The original supervisor alone processes the prospective journal phase. It
// retains the actual stop until its one-shot first-hook transfer; every exit
// reaches whole-family abort/reaping. Only the original bound owner can advance.
func serveAPKRemovalPreparation(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop) (bool, error) {
	if b == nil || b.owner != b || b.preparation == nil || stop == nil || stop.family == nil || b.original == nil || !b.original.retained {
		return false, errors.New("APK preparation journal loop lacks original stopped custody")
	}
	for {
		if err := b.check(ctx); err != nil {
			return false, err
		}
		if err := b.nativePreparationPhase(ctx, stop); err != nil {
			return false, err
		}
		received, err := receiveAPKRemovalDispatchPacketInventory(ctx, b.socket, b.keeper, b.keeperHandle, []int{0, 1})
		if err != nil {
			return false, err
		}
		raw := bytes.Clone(received.raw)
		if len(received.files) == 1 {
			var advance apkRemovalFirstHookExchange
			decodeErr := decodeAPKTransitionJSON(raw, &advance)
			canonical, encodeErr := apkExecutionJSON(advance)
			if decodeErr != nil || encodeErr != nil || !bytes.Equal(canonical, raw) {
				return false, errors.Join(errors.New("APK first-hook phase request is noncanonical"), decodeErr, encodeErr, received.Close())
			}
			advanceErr := b.advanceFirstHook(ctx, stop, advance, received.files[0])
			if err := errors.Join(advanceErr, received.Close()); err != nil {
				return b.refuseFirstHook(ctx, advance, err)
			}
			continue
		}

		if err := received.Close(); err != nil {
			return false, err
		}
		var abort apkRemovalGuardedControl
		if decodeAPKTransitionJSON(raw, &abort) == nil {
			canonical, err := apkExecutionJSON(abort)
			if err == nil && bytes.Equal(canonical, raw) && abort.Schema == apkRemovalGuardedControlSchema && abort.Operation == "abort" && abort.Challenge == b.packet.Challenge && abort.Supervisor == b.supervisor {
				return true, nil
			}
			return false, errors.New("APK preparation abort differs from its original role session")
		}
		response, err := handleAPKRemovalPreparationRequest(ctx, b, stop, raw)
		if err != nil {
			return false, err
		}
		if err := sendAPKRemovalDispatchPacket(ctx, b.socket, response, nil); err != nil {
			return false, err
		}
	}
}
