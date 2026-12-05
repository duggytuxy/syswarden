//go:build linux

package system

import (
	"context"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalKeeperMappedRuntimeRequiresOriginalHandles(t *testing.T) {
	// A real self pidfd must not substitute for the original supervisor. The
	// positive four-role constructor is a separate, explicitly native fixture.
	host, record, snapshot, _, _ := apkDormantServicesFixture(t, "syswarden-base")
	self, err := observeAPKNativeProcess(t.Context(), os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdOpen(self.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "actual-keeper-pidfd")
	defer file.Close()
	closedFD, err := unix.PidfdOpen(self.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := os.NewFile(uintptr(closedFD), "closed-keeper-pidfd")
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	inputs := apkRemovalProfileFixture()
	profile, err := bindAPKRemovalRuntimeProfile(inputs)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Supervisor.ParentPID = self.PID
	record.Plan.RuntimeSHA256 = profile.InputsSHA256
	record.Plan.StartupSHA256 = strings.Repeat("a", 64)
	digest, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	startup := &apkRemovalStartupCustody{loader: &apkRemovalLoaderCustody{root: host}, proof: apkRemovalStartupObservation{Profile: profile, InputsSHA256: record.Plan.StartupSHA256}}
	for _, kind := range []string{"foreign-supervisor-pidfd", "closed-keeper-pidfd", "keeper-parent-drift", "native-parent-drift", "nil-context", "cancelled", "changed-plan", "wrong-runtime"} {
		t.Run(kind, func(t *testing.T) {
			c := &apkRemovalPretransactionKeeper{host: host, plan: record.Plan, digest: digest, keeper: self, helper: record.Helper, keeperHandle: file, handles: []*os.File{file, file, file}, snapshot: snapshot, inputs: append([]apkRemovalRuntimeBinding(nil), inputs...), startup: startup, lock: &apkRemovalNativeLockCustody{}}
			ctx := t.Context()
			switch kind {
			case "closed-keeper-pidfd":
				c.keeperHandle = closed
			case "keeper-parent-drift":
				c.keeper.ParentPID++
			case "native-parent-drift":
				c.plan.Native.ParentPID = self.PID
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "changed-plan":
				c.digest = strings.Repeat("b", 64)
			case "wrong-runtime":
				c.inputs[0].File.Identity.Inode++
			}
			err := c.checkMappedLineage(ctx)
			if err == nil {
				t.Fatal("unbound keeper lineage accepted", kind)
			}
			if kind == "foreign-supervisor-pidfd" && !strings.Contains(err.Error(), "original process handle target differs") {
				t.Fatal("control did not reach kernel pidfd target check", err)
			}
			if kind == "keeper-parent-drift" && !strings.Contains(err.Error(), "original process generation or executable differs") {
				t.Fatal("control did not reach kernel process identity check", err)
			}
			if err := validateAPKRemovalProcessHandle(t.Context(), file, self); err != nil {
				t.Fatal("read-only refusal changed original descriptor", err)
			}
		})
	}
}
