//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"time"
)

const apkRemovalPreparationLifetime = 300 * time.Second
const apkRemovalPreparationRestoreReserve = 90 * time.Second
const apkRemovalPreparationCloseReserve = 30 * time.Second

var errAPKRemovalPreparationWorkCutover = errors.New("APK preparation reached its original restoration reserve; no new fence may start")

// The original boot deadline is never restarted by exec or a role handoff.
// Reservations admit work at settled boundaries; they cannot promise recovery
// after arbitrary I/O stalls or a genuine loss of the original live custody.
func apkRemovalPreparationRemainingAt(record apkRemovalPreparationRecord, now int64, reserve time.Duration) (time.Duration, error) {
	if now <= 0 || record.DeadlineBootNano <= now || reserve < 0 || reserve >= apkRemovalPreparationLifetime {
		return 0, errors.New("APK preparation original lifetime is unavailable")
	}
	remaining := time.Duration(record.DeadlineBootNano - now)
	if remaining > apkRemovalPreparationLifetime || remaining <= reserve {
		return 0, errors.New("APK preparation original lifetime or reserved phase expired")
	}
	return remaining - reserve, nil
}

func checkAPKRemovalPreparationWorkAt(record apkRemovalPreparationRecord, now int64) error {
	if _, err := apkRemovalPreparationRemainingAt(record, now, apkRemovalPreparationRestoreReserve+apkRemovalPreparationCloseReserve); err != nil {
		return errors.Join(errAPKRemovalPreparationWorkCutover, err)
	}
	return nil
}

func checkAPKRemovalPreparationWork(record apkRemovalPreparationRecord) error {
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		return err
	}
	return checkAPKRemovalPreparationWorkAt(record, now)
}

// Call only after the existing descriptor/credential bootstrap authenticated
// this preparation record. A serialized deadline grants no custody authority.
func apkRemovalPreparationRoleContext(parent, fallback context.Context, record *apkRemovalPreparationRecord) (context.Context, context.CancelFunc, error) {
	if record == nil {
		return fallback, func() {}, nil
	}
	if parent == nil || fallback == nil || fallback.Err() != nil {
		return nil, nil, errors.New("APK preparation bootstrap lost its original role lifetime")
	}
	if err := validateAPKRemovalPreparationRecord(*record); err != nil {
		return nil, nil, err
	}
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		return nil, nil, err
	}
	remaining, err := apkRemovalPreparationRemainingAt(*record, now, 0)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithDeadline(parent, time.Now().Add(remaining))
	return ctx, cancel, nil
}

func apkRemovalPreparationRestoreContext(record apkRemovalPreparationRecord) (context.Context, context.CancelFunc, error) {
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		return nil, nil, err
	}
	remaining, err := apkRemovalPreparationRemainingAt(record, now, apkRemovalPreparationCloseReserve)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(remaining, apkRemovalPreparationRestoreReserve))
	return ctx, cancel, nil
}
