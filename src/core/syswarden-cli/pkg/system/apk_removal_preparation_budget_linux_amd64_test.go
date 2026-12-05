//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// These tests exercise budget arithmetic only. A deadline record does not
// authenticate a process, an original owner, a journal receipt or an effect.
func TestAPKPreparationBudgetExactWorkCutover(t *testing.T) {
	if apkRemovalPreparationLifetime != 300*time.Second || apkRemovalPreparationRestoreReserve != 90*time.Second || apkRemovalPreparationCloseReserve != 30*time.Second {
		t.Fatal("preparation policy changed without updating its admitted phase boundaries")
	}
	start := int64(time.Hour)
	record := apkRemovalPreparationRecord{DeadlineBootNano: start + int64(300*time.Second)}
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		refused bool
	}{
		{"original-entry", 0, false},
		{"last-admissible-nanosecond", 180*time.Second - time.Nanosecond, false},
		{"exact-cutover", 180 * time.Second, true},
		{"after-cutover", 180*time.Second + time.Nanosecond, true},
		{"original-expiry", 300 * time.Second, true},
		{"expired-replay", 301 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAPKRemovalPreparationWorkAt(record, start+int64(tc.elapsed))
			if (err != nil) != tc.refused {
				t.Fatalf("work admission at %s: refused=%t, error=%v", tc.elapsed, tc.refused, err)
			}
			if tc.refused && !errors.Is(err, errAPKRemovalPreparationWorkCutover) {
				t.Fatalf("cutover lost its typed refusal: %v", err)
			}
		})
	}
}

func TestAPKPreparationBudgetOriginalDeadlineNeverRestarts(t *testing.T) {
	start := int64(time.Hour)
	for _, lifetime := range []time.Duration{300 * time.Second, 150 * time.Second, 45 * time.Second} {
		t.Run(lifetime.String(), func(t *testing.T) {
			record := apkRemovalPreparationRecord{Operation: "apply", Challenge: "unchanged-original-record", DeadlineBootNano: start + int64(lifetime)}
			before := record
			for _, elapsed := range []time.Duration{0, time.Nanosecond, lifetime / 2, lifetime - time.Nanosecond} {
				remaining, err := apkRemovalPreparationRemainingAt(record, start+int64(elapsed), 0)
				if err != nil || remaining != lifetime-elapsed {
					t.Fatalf("original lifetime %s after %s: got %s, %v", lifetime, elapsed, remaining, err)
				}
				if !reflect.DeepEqual(record, before) {
					t.Fatal("budget observation modified the original record")
				}
			}
			for _, elapsed := range []time.Duration{lifetime, lifetime + time.Nanosecond, lifetime + time.Minute} {
				remaining, err := apkRemovalPreparationRemainingAt(record, start+int64(elapsed), 0)
				if err == nil || remaining != 0 {
					t.Fatalf("expired original record obtained a new lifetime: %s, %v", remaining, err)
				}
			}
			if !reflect.DeepEqual(record, before) {
				t.Fatal("expired refusal modified the original record")
			}
		})
	}
}

func TestAPKPreparationBudgetRecoveryAfterWorkRefusal(t *testing.T) {
	start := int64(time.Hour)
	record := apkRemovalPreparationRecord{DeadlineBootNano: start + int64(300*time.Second)}
	for _, tc := range []struct {
		name      string
		elapsed   time.Duration
		recovery  time.Duration
		available bool
	}{
		{"exact-work-cutover", 180 * time.Second, 90 * time.Second, true},
		{"admitted-unit-overrun", 195 * time.Second, 75 * time.Second, true},
		{"last-recovery-nanosecond", 270*time.Second - time.Nanosecond, time.Nanosecond, true},
		{"close-reserve-only", 270 * time.Second, 0, false},
		{"original-expired", 300 * time.Second, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := start + int64(tc.elapsed)
			if !errors.Is(checkAPKRemovalPreparationWorkAt(record, now), errAPKRemovalPreparationWorkCutover) {
				t.Fatal("new work was admitted inside the restoration or close reserve")
			}
			remaining, err := apkRemovalPreparationRemainingAt(record, now, apkRemovalPreparationCloseReserve)
			if (err == nil) != tc.available || remaining != tc.recovery {
				t.Fatalf("recovery after %s: got %s, %v", tc.elapsed, remaining, err)
			}
			// A policy refusal preserves the remaining original lifetime. It
			// neither restarts that lifetime nor consumes the close reserve.
			if tc.available && remaining+apkRemovalPreparationCloseReserve != 300*time.Second-tc.elapsed {
				t.Fatal("recovery arithmetic lost the original close reservation")
			}
		})
	}
}

func TestAPKPreparationBudgetInvalidAndExtremeBounds(t *testing.T) {
	const maxBoot = int64(1<<63 - 1)
	const minBoot = -maxBoot - 1
	start := int64(time.Hour)
	for _, tc := range []struct {
		name     string
		now      int64
		deadline int64
		reserve  time.Duration
	}{
		{"zero-clock", 0, int64(time.Minute), 0},
		{"negative-clock", -1, maxBoot, 0},
		{"minimum-clock", minBoot, maxBoot, 0},
		{"zero-deadline", start, 0, 0},
		{"negative-deadline", start, -1, 0},
		{"minimum-deadline", maxBoot, minBoot, 0},
		{"equal-deadline", start, start, 0},
		{"past-deadline", start, start - 1, 0},
		{"beyond-original-maximum", start, start + int64(300*time.Second) + 1, 0},
		{"extreme-future-deadline", 1, maxBoot, 0},
		{"negative-reservation", start, start + int64(time.Minute), -1},
		{"entire-lifetime-reserved", start, start + int64(300*time.Second), 300 * time.Second},
		{"excessive-reservation", start, start + int64(300*time.Second), time.Duration(maxBoot)},
		{"exactly-reserved", start, start + int64(30*time.Second), 30 * time.Second},
		{"less-than-reserved", start, start + int64(30*time.Second) - 1, 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := apkRemovalPreparationRecord{DeadlineBootNano: tc.deadline}
			before := record
			remaining, err := apkRemovalPreparationRemainingAt(record, tc.now, tc.reserve)
			if err == nil || remaining != 0 {
				t.Fatalf("invalid original bounds acquired time: %s, %v", remaining, err)
			}
			if !reflect.DeepEqual(record, before) {
				t.Fatal("invalid-bound refusal modified the record")
			}
		})
	}
	// A valid duration near the integer limit must not be mistaken for a
	// wrapped or negative clock, and exactly one nanosecond remains usable.
	record := apkRemovalPreparationRecord{DeadlineBootNano: maxBoot}
	remaining, err := apkRemovalPreparationRemainingAt(record, maxBoot-int64(300*time.Second), 120*time.Second)
	if err != nil || remaining != 180*time.Second {
		t.Fatalf("valid maximum clock boundary: %s, %v", remaining, err)
	}
	remaining, err = apkRemovalPreparationRemainingAt(record, maxBoot-1, 0)
	if err != nil || remaining != time.Nanosecond {
		t.Fatalf("last original nanosecond: %s, %v", remaining, err)
	}
}

func apkPreparationBudgetRecord(t *testing.T, remaining time.Duration) apkRemovalPreparationRecord {
	t.Helper()
	_, _, record := apkPreparationRecordFixture()
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		t.Fatal(err)
	}
	record.DeadlineBootNano = now + int64(remaining)
	return record
}

func TestAPKPreparationRoleContextPreservesOriginalAndParentBounds(t *testing.T) {
	for _, lifetime := range []time.Duration{240 * time.Second, 45 * time.Second} {
		t.Run(lifetime.String(), func(t *testing.T) {
			before := time.Now()
			record := apkPreparationBudgetRecord(t, lifetime)
			fallback, cancelFallback := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancelFallback()
			ctx, cancel, err := apkRemovalPreparationRoleContext(t.Context(), fallback, &record)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			deadline, bounded := ctx.Deadline()
			// The one-second tolerance covers the independent boot and Go
			// clock reads. It cannot conceal either a 300-second restart or
			// retention of the ten-second bootstrap deadline.
			if !bounded || deadline.Before(before.Add(lifetime-time.Second)) || deadline.After(time.Now().Add(lifetime)) {
				t.Fatalf("role did not adopt its original remaining lifetime: bounded=%t, deadline=%s", bounded, deadline)
			}
		})
	}
	t.Run("shorter-parent", func(t *testing.T) {
		record := apkPreparationBudgetRecord(t, 240*time.Second)
		parent, cancelParent := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelParent()
		ctx, cancel, err := apkRemovalPreparationRoleContext(parent, parent, &record)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		want, _ := parent.Deadline()
		got, bounded := ctx.Deadline()
		if !bounded || !got.Equal(want) {
			t.Fatal("original record extended the shorter parent deadline")
		}
	})
	t.Run("canceled-parent", func(t *testing.T) {
		record := apkPreparationBudgetRecord(t, 240*time.Second)
		parent, cancelParent := context.WithCancel(t.Context())
		cancelParent()
		fallback, cancelFallback := context.WithTimeout(t.Context(), time.Minute)
		defer cancelFallback()
		ctx, cancel, err := apkRemovalPreparationRoleContext(parent, fallback, &record)
		if err != nil {
			return
		}
		defer cancel()
		if ctx == nil || !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal("original record revived a canceled parent")
		}
	})
	t.Run("generic-fallback", func(t *testing.T) {
		fallback, cancelFallback := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancelFallback()
		ctx, cancel, err := apkRemovalPreparationRoleContext(t.Context(), fallback, nil)
		if err != nil || ctx != fallback || cancel == nil {
			t.Fatal("generic role lost its exact original fallback", err)
		}
		cancel()
		if fallback.Err() != nil {
			t.Fatal("generic no-op cancellation canceled its caller-owned fallback")
		}
	})
}

func TestAPKPreparationRoleContextRefusesUnavailableOriginalBounds(t *testing.T) {
	for _, kind := range []string{"expired-fallback", "canceled-fallback", "expired-record", "extended-record", "invalid-record", "nil-parent", "nil-fallback"} {
		t.Run(kind, func(t *testing.T) {
			record := apkPreparationBudgetRecord(t, 240*time.Second)
			fallback, cancelFallback := context.WithTimeout(t.Context(), time.Minute)
			defer cancelFallback()
			var parent context.Context = t.Context()
			switch kind {
			case "expired-fallback":
				fallback, cancelFallback = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				defer cancelFallback()
			case "canceled-fallback":
				cancelFallback()
			case "expired-record":
				record.DeadlineBootNano = 1
			case "extended-record":
				record = apkPreparationBudgetRecord(t, 301*time.Second)
			case "invalid-record":
				record.Schema = "invalid"
			case "nil-parent":
				parent = nil
			case "nil-fallback":
				fallback = nil
			}
			before := record
			ctx, cancel, err := apkRemovalPreparationRoleContext(parent, fallback, &record)
			if cancel != nil {
				cancel()
			}
			if err == nil || ctx != nil || !reflect.DeepEqual(record, before) {
				t.Fatal("unavailable original bounds acquired a role context or changed the record", err)
			}
		})
	}
}

func TestAPKPreparationRestoreContextReservesOriginalCloseTime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		remaining time.Duration
		want      time.Duration
	}{
		{"full-restoration-cap", 240 * time.Second, 90 * time.Second},
		{"original-end-minus-close", 75 * time.Second, 45 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now()
			record := apkPreparationBudgetRecord(t, tc.remaining)
			original := record
			ctx, cancel, err := apkRemovalPreparationRestoreContext(record)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			deadline, bounded := ctx.Deadline()
			if !bounded || deadline.Before(before.Add(tc.want-time.Second)) || deadline.After(time.Now().Add(tc.want)) || !reflect.DeepEqual(record, original) {
				t.Fatal("restoration extended its cap, consumed close time or changed the record")
			}
		})
	}
	for _, remaining := range []time.Duration{30 * time.Second, time.Second, -time.Second} {
		t.Run("refuse-"+remaining.String(), func(t *testing.T) {
			record := apkPreparationBudgetRecord(t, remaining)
			ctx, cancel, err := apkRemovalPreparationRestoreContext(record)
			if cancel != nil {
				cancel()
			}
			if err == nil || ctx != nil {
				t.Fatal("restoration consumed the close reserve or restarted an expired deadline")
			}
		})
	}
}
