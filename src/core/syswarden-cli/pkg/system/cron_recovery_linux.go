//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"

	"syswarden-cli/pkg/cronstate"
)

// PrepareCronRecovery uses the command-free spool reader, independently
// attested live provider, and the existing durable owned scheduling journal.
func PrepareCronRecovery(ctx context.Context) (*cronstate.RecoveryPlan, error) {
	provider, revalidate, err := captureActivationSchedulingProvider(ctx, "")
	if err != nil {
		return nil, err
	}
	options, err := cronRecoveryOptionsAt(ctx, provider, revalidate, "/", 0, 0)
	if err != nil {
		return nil, err
	}
	return cronstate.PrepareRecovery(ctx, options)
}

func cronRecoveryOptionsAt(ctx context.Context, provider CronDProviderEvidence, revalidate func() error, root string, uid, gid uint32) (cronstate.Options, error) {
	if ctx == nil || revalidate == nil {
		return cronstate.Options{}, errors.New("cron recovery provider evidence is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return cronstate.Options{}, err
	}
	spool, err := activationCronSpoolForProvider(provider)
	if err != nil {
		return cronstate.Options{}, err
	}
	before, err := readActivationRootCron(root, spool, uid)
	if err != nil {
		return cronstate.Options{}, err
	}
	options := cronstate.DefaultOptions(func() (string, bool, error) {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		current, err := readActivationRootCron(root, spool, uid)
		if err != nil {
			return "", false, err
		}
		if !reflect.DeepEqual(before.Directories, current.Directories) || before.Present != current.Present || before.File != current.File || !bytes.Equal(before.content, current.content) {
			return "", false, fmt.Errorf("administrator root crontab changed during recovery review")
		}
		return string(current.content), current.Present, nil
	})
	options.RevalidateLifecycle = VerifyCronWriterLifecycle
	options.RootPath = root
	options.DirectoryOwnerUID, options.FileOwnerUID = int(uid), int(uid)
	options.DirectoryOwnerGID, options.FileOwnerGID = int(gid), int(gid)
	options.AttestCronDProvider = func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return revalidate()
	}
	return options, nil
}
