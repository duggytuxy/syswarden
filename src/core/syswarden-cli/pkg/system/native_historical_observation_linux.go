//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// This live capability is private to the approved native coordinator. A saved
// record, environment value or a similarly named path never grants it. Readers
// retain physical identities for all final checks and normalize only the exact
// held CLI observation after its complete read has been revalidated.
type nativeHistoricalObservationKey struct{}

func withHistoricalNativeObservation(ctx context.Context, owner *nativeHistoricalExecutable) context.Context {
	return context.WithValue(ctx, nativeHistoricalObservationKey{}, owner)
}

func historicalNativeObservationOwner(ctx context.Context, path string, identity apkTransitionIdentity) (*nativeHistoricalExecutable, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("historical runtime observation has no live context")
	}
	owner, _ := ctx.Value(nativeHistoricalObservationKey{}).(*nativeHistoricalExecutable)
	if owner == nil || owner.root == nil || owner.file == nil || path != filepath.Join(owner.root.Name(), owner.path) {
		return nil, nil
	}
	// Normal candidate payload after replacement needs no permission exception.
	// A non-executable replacement is never adopted as the held historical source.
	if identity.Mode&0111 != 0 && (identity.Device != owner.fenced.Identity.Device || identity.Inode != owner.fenced.Identity.Inode) {
		return nil, nil
	}
	if identity != owner.fenced.Identity {
		return nil, errors.New("historical runtime observation differs from the held source inode")
	}
	if err := owner.Validate(false); err != nil {
		return nil, err
	}
	return owner, nil
}

func normalizeHistoricalNativeObservation(ctx context.Context, path string, actual nativeActivationRuntimeFile) (nativeActivationRuntimeFile, error) {
	owner, err := historicalNativeObservationOwner(ctx, path, actual.Identity)
	if err != nil || owner == nil {
		return actual, err
	}
	if actual != owner.fenced {
		return actual, errors.New("historical runtime bytes differ from the held source")
	}
	return owner.original, nil
}

func hashStandalonePayloadWithHistorical(ctx context.Context, path string, file *os.File, mode os.FileMode) (removalArtifactIdentity, string, error) {
	if ctx == nil {
		return hashStandalonePayload(file, mode)
	}
	info, err := file.Stat()
	identity, identityErr := exactRemovalArtifactIdentity(info)
	if err != nil || identityErr != nil {
		return identity, "", errors.Join(err, identityErr)
	}
	owner, err := historicalNativeObservationOwner(ctx, path, apkOriginalIdentity(identity))
	if err != nil {
		return identity, "", err
	}
	expected := mode
	if owner != nil {
		if owner.original.Identity.Mode != syscall.S_IFREG|uint32(mode) {
			return identity, "", errors.New("historical observation cannot change the original payload contract")
		}
		expected = os.FileMode(owner.fenced.Identity.Mode & 0777)
	}
	actual, digest, err := hashStandalonePayload(file, expected)
	if err != nil || owner == nil {
		return actual, digest, err
	}
	if actual != identity || digest != owner.original.SHA256 {
		return actual, digest, errors.New("historical source payload changed during bounded hashing")
	}
	return actual, digest, owner.Validate(false)
}

func historicalRemovalIdentity(identity apkTransitionIdentity) removalArtifactIdentity {
	return removalArtifactIdentity{dev: identity.Device, ino: identity.Inode, nlink: identity.Links,
		size: identity.Size, mode: identity.Mode, uid: identity.UID, gid: identity.GID,
		mtime: syscall.Timespec{Sec: identity.ModifiedSec, Nsec: identity.ModifiedNS},
		ctime: syscall.Timespec{Sec: identity.ChangedSec, Nsec: identity.ChangedNS}}
}
