//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func apkFixtureKeeperPID(t *testing.T, pid int) int32 {
	t.Helper()
	if pid > 0 && pid <= 1<<31-1 {
		return int32(pid)
	}
	t.Fatal("keeper fixture PID outside the native credential range")
	return 0
}

func TestAPKRemovalPretransactionManagerRequiresActualUnusedHandoff(t *testing.T) {
	record, snapshot := apkKeeperJournalFixture(t, "syswarden-base")
	keeper := record.Keeper
	keeper.ParentPID = os.Getpid()
	digest, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"absent", "unreceived", "used", "foreign-plan", "foreign-keeper", "foreign-helper", "missing-handle", "foreign-credentials", "replaced-handle-object"} {
		t.Run(kind, func(t *testing.T) {
			// These inert descriptors are deliberately not valid pidfds. Every
			// case must refuse at the earlier receipt-provenance boundary.
			var handles [3]*os.File
			for i := range handles {
				handles[i], err = os.Open(os.DevNull)
				if err != nil {
					t.Fatal(err)
				}
				defer handles[i].Close()
			}
			h := &apkRemovalKeeperHandoff{Helper: record.Helper, Credentials: unix.Ucred{Pid: apkFixtureKeeperPID(t, keeper.PID), Uid: systemTestUID(t), Gid: systemTestGID(t)}, PacketBytes: 1, Handles: append([]*os.File(nil), handles[:]...), preparation: &apkRemovalKeeperPreparationClaim{planSHA256: digest, keeper: keeper, helper: record.Helper, handles: handles}}
			switch kind {
			case "absent":
				h = nil
			case "unreceived":
				h.preparation = nil
			case "used":
				h.preparation.used = true
			case "foreign-plan":
				h.preparation.planSHA256 = strings.Repeat("a", 64)
			case "foreign-keeper":
				h.preparation.keeper.Start++
			case "foreign-helper":
				h.Helper.Start++
			case "missing-handle":
				h.Handles = h.Handles[:2]
			case "foreign-credentials":
				h.Credentials.Pid++
			case "replaced-handle-object":
				h.Handles[0] = nil
			}
			host := t.TempDir()
			o, err := prepareAPKRemovalPretransactionManager(t.Context(), host, h, nil, keeper, record.Plan, snapshot, nil, &authenticatedAPKCandidate{})
			if err == nil || o != nil {
				t.Fatal("unreceived or altered handoff reached preparation", err)
			}
			want := "unused actual original keeper handoff"
			if kind == "replaced-handle-object" {
				want = "received descriptor objects changed"
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatal("handoff refusal occurred at the wrong boundary", kind, err)
			}
			entries, err := os.ReadDir(host)
			if err != nil || len(entries) != 0 {
				t.Fatal("refusal wrote prospective debt", err)
			}
		})
	}
}

func TestAPKRemovalPretransactionManagerFixedStorePreservesPriorDebt(t *testing.T) {
	host, record, _, _ := apkManagerCustodyFixture(t)
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(raw)
	if s, _, err := claimAPKRemovalManagerAttempt(t.Context(), host, "../foreign"); err == nil || s != nil {
		t.Fatal("invalid candidate acquired fixed store", err)
	}
	s, receiptPath, err := claimAPKRemovalManagerAttempt(t.Context(), host, digest)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if filepath.Dir(receiptPath) != s.paths[3] || filepath.Base(receiptPath) != "manager-"+digest {
		t.Fatal("attempt escaped exact fixed namespace")
	}
	if other, _, err := claimAPKRemovalManagerAttempt(t.Context(), host, digest); err == nil || other != nil {
		t.Fatal("second owner bypassed store flock", err)
	}
	if err := os.Mkdir(receiptPath, 0700); err != nil {
		t.Fatal(err)
	}
	prior := filepath.Join(receiptPath, "partial-intent")
	if err := os.WriteFile(prior, []byte("retained prior bytes"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, _, err := claimAPKRemovalManagerAttempt(t.Context(), host, digest); err == nil || other != nil {
		t.Fatal("prior partial debt was adopted", err)
	}
	if got, err := readSystemTestFileAt(receiptPath, "partial-intent"); err != nil || string(got) != "retained prior bytes" {
		t.Fatal("refusal changed prior debt", err)
	}
}

func TestAPKRemovalPretransactionManagerKeepsActualMutexUntilOriginalReaping(t *testing.T) {
	// This constructs an expressly synthetic failed adapter around real local
	// mutexes, receipts and child pidfds. Only the separate guarded Alpine test
	// exercises actual handoff/startup/authenticated preparation admission.
	host, record, dormant, original := apkManagerCustodyFixture(t)
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	store, receiptPath, err := claimAPKRemovalManagerAttempt(t.Context(), host, apkTransitionDigest(raw))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := acquireAPKRemovalManagerCustodyRetained(t.Context(), host, record, dormant, original, receiptPath, raw)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	roles := &apkRemovalKeeperRecovery{host: host}
	o := &apkRemovalPretransactionManager{preparation: &apkRemovalDormantPreparation{host: host, roles: roles, manager: manager, recordRaw: raw, recordSHA256: apkTransitionDigest(raw)}, store: store, receiptPath: receiptPath, attempted: true, failed: true}
	t.Cleanup(func() { _ = o.closeReferences() })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var children []*exec.Cmd
	var inputs []io.WriteCloser
	for range 4 {
		child := exec.CommandContext(t.Context(), self, "-test.run=^TestAPKRemovalKeeperExitHelper$", "-test.timeout=15s") // #nosec G204 -- Exact current test executable and fixed inert helper.
		child.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
		child.WaitDelay = time.Second
		input, err := child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = input.Close()
			if child.ProcessState == nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		})
		fd, err := unix.PidfdOpen(child.Process.Pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		roles.handles = append(roles.handles, os.NewFile(uintptr(fd), "inert-original-preparation-role"))
		children, inputs = append(children, child), append(inputs, input)
	}
	conflict := func(want bool) {
		t.Helper()
		for _, mutex := range manager.Record().Mutexes {
			f, err := openSystemTestFileAt(host, mutex.Path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			_ = f.Close()
			if want && !errors.Is(err, unix.EWOULDBLOCK) || !want && err != nil {
				t.Fatal("unexpected actual manager exclusion", want, err)
			}
		}
	}
	for i, child := range children {
		if err := o.CloseAfterReaping(t.Context()); err == nil || o.closed {
			t.Fatal("live original role released manager", i, err)
		}
		conflict(true)
		if err := errors.Join(inputs[i].Close(), child.Wait()); err != nil {
			t.Fatal(err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := o.CloseAfterReaping(cancelled); !errors.Is(err, context.Canceled) || o.closed {
		t.Fatal("cancelled cleanup released owner", err)
	}
	conflict(true)
	cleanup, cancelCleanup := context.WithTimeout(t.Context(), time.Second)
	defer cancelCleanup()
	if err := o.CloseAfterReaping(cleanup); err != nil || !o.closed {
		t.Fatal("reaped cleanup failed", err)
	}
	conflict(false)
	_, _, _, savedPath, binding, debt := o.Evidence()
	if savedPath != receiptPath || len(binding.Leaves) != 7 || !debt.CleanupRequired || debt.ConsumerExclusion || debt.RecoveryAuthorized || debt.RestoredOriginalAbsence {
		t.Fatal("resource release lost debt or fabricated authority")
	}
	reopened, err := openAPKRemovalManagerReceipts(t.Context(), receiptPath, host, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.writer || !reopened.released {
		t.Fatal("reopened receipt gained live authority")
	}
	if _, err := os.Stat(filepath.Join(receiptPath, "original.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("adapter published an original journal", err)
	}
}

// This tests only shared claim consumption around inert descriptors. It neither
// manufactures a received SCM packet nor claims positive native preparation.
func TestAPKRemovalPretransactionManagerClaimCopiesAndConcurrentCalls(t *testing.T) {
	record, _ := apkKeeperJournalFixture(t, "syswarden-base")
	digest, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	var handles [3]*os.File
	for i := range handles {
		handles[i], err = os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer handles[i].Close()
	}
	for _, concurrent := range []bool{false, true} {
		h := &apkRemovalKeeperHandoff{Helper: record.Helper, Credentials: unix.Ucred{Pid: apkFixtureKeeperPID(t, record.Keeper.PID), Uid: systemTestUID(t), Gid: systemTestGID(t)}, PacketBytes: 1, Handles: append([]*os.File(nil), handles[:]...), preparation: &apkRemovalKeeperPreparationClaim{planSHA256: digest, keeper: record.Keeper, helper: record.Helper, handles: handles}}
		copied := *h
		if !concurrent {
			_, got, err := claimAPKRemovalManagerHandoff(h, record.Keeper, digest)
			if err != nil || len(got) != 3 {
				t.Fatal("inert claim boundary failed", err)
			}
			got[0] = nil
			if _, _, err := claimAPKRemovalManagerHandoff(&copied, record.Keeper, digest); err == nil {
				t.Fatal("shallow copy bypassed one-shot claim")
			}
			continue
		}
		gate := make(chan struct{})
		results := make(chan error, 2)
		var done sync.WaitGroup
		for _, value := range []*apkRemovalKeeperHandoff{h, &copied} {
			done.Add(1)
			go func() {
				defer done.Done()
				<-gate
				_, _, err := claimAPKRemovalManagerHandoff(value, record.Keeper, digest)
				results <- err
			}()
		}
		close(gate)
		done.Wait()
		close(results)
		successes := 0
		for err := range results {
			if err == nil {
				successes++
			}
		}
		if successes != 1 {
			t.Fatal("concurrent copies did not share one claim", successes)
		}
	}
}
