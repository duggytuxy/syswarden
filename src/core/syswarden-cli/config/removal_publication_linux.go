//go:build linux

package config

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// RemovalPublication retains the existing configuration-directory flock used by
// configuration and approval publishers. It does not interpret policy, create
// activation state, prove runtime absence or authorize any removal effect.
// Every non-nil return, including failure, belongs to its original caller until
// that caller has reaped its native family. This handle is single-owner only.
type RemovalPublication struct {
	owner            *RemovalPublication
	lease            *activationPolicyLease
	path             string
	uid              uint32
	identity         activationDirectoryIdentity
	absence          *ActivationAbsence
	absenceAttempted bool
	referenceIssued  bool
	failed, closed   bool
}

func HoldRemovalPublication(ctx context.Context) (*RemovalPublication, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("removal publication custody requires root")
	}
	return holdRemovalPublicationAt(ctx, "/etc/syswarden/config", 0)
}

func holdRemovalPublicationAt(ctx context.Context, path string, uid uint32) (*RemovalPublication, error) {
	if ctx == nil {
		return nil, errors.New("removal publication custody requires a live context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, identity, err := openActivationDirectory(path, uid)
	if err != nil {
		return nil, err
	}
	expected, statErr := root.Stat(".")
	if err := errors.Join(statErr, root.Close()); err != nil {
		return nil, err
	}
	lease, err := lockConfigurationDirectoryRetainingFailure(path, uid, expected, unix.LOCK_EX)
	if lease == nil {
		return nil, err
	}
	held := &RemovalPublication{lease: lease, path: path, uid: uid, identity: identity, failed: true}
	held.owner = held
	if err != nil {
		return held, err
	}
	held.failed = false
	if err := held.Revalidate(ctx); err != nil {
		return held, err
	}
	return held, nil
}

func (held *RemovalPublication) Revalidate(ctx context.Context) (result error) {
	if held == nil || held.owner != held || held.closed || held.failed || held.lease == nil || held.lease.file == nil || ctx == nil {
		return errors.New("removal publication custody is not its original live owner")
	}
	defer func() {
		if result != nil {
			held.failed = true
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	retained, err := held.lease.file.Stat()
	if err != nil {
		return err
	}
	actual, err := activationDirectoryFrom(retained, held.uid)
	if err != nil || actual != held.identity {
		return errors.Join(errors.New("retained removal configuration directory changed"), err)
	}
	named, actual, err := openActivationDirectory(held.path, held.uid)
	if err != nil {
		return err
	}
	closeErr := named.Close()
	if actual != held.identity || closeErr != nil {
		return errors.Join(errors.New("named removal configuration directory changed"), closeErr)
	}
	return ctx.Err()
}

func (held *RemovalPublication) Close() error {
	if held == nil {
		return nil
	}
	if held.owner != held {
		return errors.New("copied removal publication handle cannot close original custody")
	}
	if held.closed {
		return nil
	}
	held.closed = true
	return errors.Join(held.absence.Close(), held.lease.Close())
}
