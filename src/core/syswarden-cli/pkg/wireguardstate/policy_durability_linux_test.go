//go:build linux

package wireguardstate

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPendingPolicyDurabilityPreservesInterruptedEvidence(t *testing.T) {
	for _, phase := range []string{"fence-intent", "fence-stage", "fence-prepared", "fence-published", "policy-intent", "policy-server-stage", "policy-manifest-stage", "policy-prepared", "policy-server-exchange", "policy-manifest-exchange"} {
		t.Run(phase, func(t *testing.T) {
			root, uid, gid, source, _ := openRCPolicyFenceFixture(t)
			stop := errors.New("interrupted publication")
			fenceHook, policyHook, syncHook := openRCPolicyFenceFault, policyTransitionFault, syncPolicyDurabilityFile
			t.Cleanup(func() {
				openRCPolicyFenceFault = fenceHook
				policyTransitionFault = policyHook
				syncPolicyDurabilityFile = syncHook
			})
			openRCPolicyFenceFault = func(point string) error {
				if phase == "fence-"+point {
					return stop
				}
				return nil
			}
			policyTransitionFault = func(point string) error {
				if phase == "policy-"+point {
					return stop
				}
				return nil
			}
			guard := func() error { return nil }
			if err := runGuardedPolicyFixture(root, uid, gid, source, guard); !errors.Is(err, stop) {
				t.Fatal("publication boundary not reached", err)
			}
			openRCPolicyFenceFault = fenceHook
			policyTransitionFault = policyHook
			before := observeOwnedPolicyFiles(t, root)
			fence, err := InspectOpenRCPolicyFence(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			confirm := func() error { return ConfirmOpenRCPolicyFenceDurability(root, uid, gid, guard) }
			if strings.HasPrefix(phase, "policy-") {
				confirm = func() error { return ConfirmPolicyTransitionDurability(root, uid, gid, guard) }
			}
			calls := 0
			syncPolicyDurabilityFile = func(file *os.File) error { calls++; return syncHook(file) }
			if err := confirm(); err != nil || calls == 0 {
				t.Fatal("retained state did not synchronize", calls, err)
			}
			total := calls
			for failAt := 1; failAt <= total; failAt++ {
				calls = 0
				syncPolicyDurabilityFile = func(file *os.File) error {
					calls++
					err := syncHook(file)
					if calls == failAt {
						return errors.Join(err, stop)
					}
					return err
				}
				if err := confirm(); !errors.Is(err, stop) {
					t.Fatal("uncertain fsync reported success", failAt, err)
				}
				if after := observeOwnedPolicyFiles(t, root); !reflect.DeepEqual(before, after) {
					t.Fatal("resynchronization changed policy evidence", failAt)
				}
				current, err := InspectOpenRCPolicyFence(root, uid, gid)
				if err != nil || !reflect.DeepEqual(fence, current) {
					t.Fatal("resynchronization changed fence evidence", failAt, err)
				}
				if err := RefusePendingPolicyTransition(root); err == nil {
					t.Fatal("uncertain synchronization released ordinary lifecycle")
				}
			}
			syncPolicyDurabilityFile = syncHook
			if err := confirm(); err != nil {
				t.Fatal("exact synchronization retry failed", err)
			}
			if err := runGuardedPolicyFixture(root, uid, gid, source, guard); err != nil {
				t.Fatal("reviewed file-only continuation failed", err)
			}
		})
	}
}
