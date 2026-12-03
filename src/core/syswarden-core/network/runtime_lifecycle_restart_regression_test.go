package network

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"syswarden-core/firewall"
)

func TestRuntimeLifecycleRepeatedRestartKeepsOriginalDeadline(t *testing.T) {
	manager, native := lifecycleManagerFixture(t)
	const entry = "192.0.2.91"
	if err := manager.BanWithTTL(entry, time.Minute); err != nil {
		t.Fatal(err)
	}
	original, _, err := manager.store.load()
	if err != nil {
		t.Fatal(err)
	}
	deadline := original.Records[0].ExpiresAt
	for i := 0; i < 20; i++ {
		native.entries = make(map[string]firewall.NativeRuntimeEntrySnapshot)
		native.now = native.now.Add(1100 * time.Millisecond)
		if err := manager.restoreRetainedClaimsAtStartup(); err != nil {
			t.Fatal(err)
		}
		current, pending, err := manager.store.load()
		if err != nil || pending != nil || current.Records[0].ExpiresAt != deadline {
			t.Fatalf("restart %d changed original expiration: %+v, %v", i, current.Records, err)
		}
	}
	expiry, _ := runtimeLifecycleTime(deadline)
	native.now = expiry.Add(time.Millisecond)
	native.entries = make(map[string]firewall.NativeRuntimeEntrySnapshot)
	if err := manager.restoreRetainedClaimsAtStartup(); err != nil {
		t.Fatal(err)
	}
	if len(native.entries) != 0 {
		t.Fatal("restart resurrected the original expired claim")
	}
}

func TestRuntimeLifecycleRestartRefusesConflictingNativeClaim(t *testing.T) {
	for _, kind := range []string{"permanent", "longer", "shorter", "timed-instead-of-permanent"} {
		t.Run(kind, func(t *testing.T) {
			manager, native := lifecycleManagerFixture(t)
			const entry = "192.0.2.92"
			var err error
			if kind == "timed-instead-of-permanent" {
				err = manager.BanPermanent(entry)
			} else {
				err = manager.BanWithTTL(entry, time.Minute)
			}
			if err != nil {
				t.Fatal(err)
			}
			original, _, err := manager.store.load()
			if err != nil {
				t.Fatal(err)
			}
			witness := native.entries[entry]
			switch kind {
			case "permanent":
				witness.Permanent = true
				witness.ExpiresAt = time.Time{}
			case "longer":
				witness.ExpiresAt = witness.ExpiresAt.Add(time.Minute)
			case "shorter":
				witness.ExpiresAt = witness.ExpiresAt.Add(-30 * time.Second)
			default:
				witness.Permanent = false
				witness.ExpiresAt = native.now.Add(time.Minute)
			}
			native.entries[entry] = witness
			if err := manager.restoreRetainedClaimsAtStartup(); err == nil {
				t.Fatal("restart adopted a conflicting native claim")
			}
			after, pending, err := manager.store.load()
			if err != nil || pending != nil || !reflect.DeepEqual(original, after) || native.entries[entry] != witness {
				t.Fatal("refused restart changed durable or native state", err)
			}
		})
	}
}

func TestRuntimeLifecycleRestartKeepsPendingIntentOnWrongPostWitness(t *testing.T) {
	manager, native := lifecycleManagerFixture(t)
	const entry = "192.0.2.93"
	if err := manager.BanWithTTL(entry, time.Minute); err != nil {
		t.Fatal(err)
	}
	original, _, err := manager.store.load()
	if err != nil {
		t.Fatal(err)
	}
	native.entries = make(map[string]firewall.NativeRuntimeEntrySnapshot)
	native.afterApply = func() error {
		w := native.entries[entry]
		w.ExpiresAt = w.ExpiresAt.Add(time.Minute)
		native.entries[entry] = w
		return nil
	}
	if err := manager.restoreRetainedClaimsAtStartup(); err == nil {
		t.Fatal("restart committed a wrong native expiration")
	}
	after, pending, err := manager.store.load()
	if err != nil || pending == nil || !reflect.DeepEqual(original, after) || pending.Intent.ExpiresAt != original.Records[0].ExpiresAt {
		t.Fatal("failed restart lost original history or exact recovery intent", err)
	}
	if _, err := newRuntimeLifecycleManager(manager.ctx, native, manager.store); err == nil {
		t.Fatal("restart bypassed pending recovery")
	}
}

func TestRuntimeLifecycleRestartInterruptedApplyKeepsOriginalDeadline(t *testing.T) {
	manager, native := lifecycleManagerFixture(t)
	const entry = "192.0.2.94"
	if err := manager.BanWithTTL(entry, time.Minute); err != nil {
		t.Fatal(err)
	}
	original, _, err := manager.store.load()
	if err != nil {
		t.Fatal(err)
	}
	native.entries = make(map[string]firewall.NativeRuntimeEntrySnapshot)
	native.now = native.now.Add(1100 * time.Millisecond)
	native.afterApply = func() error { return errors.New("interrupted native replay") }
	if err := manager.restoreRetainedClaimsAtStartup(); err == nil {
		t.Fatal("interrupted replay passed")
	}
	after, pending, err := manager.store.load()
	if err != nil || pending == nil || !reflect.DeepEqual(original, after) || pending.Intent.ExpiresAt != original.Records[0].ExpiresAt {
		t.Fatal("interruption lost exact original recovery deadline", err)
	}
}
