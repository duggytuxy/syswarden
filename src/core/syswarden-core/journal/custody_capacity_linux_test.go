package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Interrupt after the normal synchronized anchor append but before the
// independent completion. All other operations use the real local ledger.
type stopBeforeFinish struct{ RestartCustody }
type interruptedLease struct{ RestartLease }

func (b stopBeforeFinish) Acquire() (RestartLease, error) {
	l, err := b.RestartCustody.Acquire()
	if err != nil {
		return nil, err
	}
	return interruptedLease{l}, nil
}

func (interruptedLease) Finish(CustodyIntent) error { return unix.EIO }

// Build a bounded prior history in one pass. Distinct authorization
// decisions consume capacity without requiring additional publications.
func nearCapacityCustody(t *testing.T, f recoveryFixture, free int) (*os.File, string) {
	t.Helper()
	dir, path := testDirectory(t)
	state, err := custodyEnrollment(testEnrollment())
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	var tip custodyTip
	add := func(operation, plan, decision string) {
		t.Helper()
		tip.count++
		frame, err := custodyFrame(state, tip.count, operation, plan, decision, tip.hash)
		if err != nil {
			t.Fatal(err)
		}
		copy(tip.hash[:], frame[len(frame)-len(tip.hash):])
		data = append(data, frame...)
	}
	add("bootstrap", "", "")
	state.Pending = syntheticIntent()
	state.Pending.After = f.expected
	add("prepare", "", "")
	for tip.count < MaxCustodyRecords-free-1 {
		add("approve", strings.Repeat("a", 64), recoveryDigest([]byte(strconv.Itoa(tip.count))))
	}
	state.Head, state.Pending = f.expected, CustodyIntent{}
	add("finish", "", "")
	name := filepath.Join(path, custodyFileName)
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	return dir, name
}

func TestLocalCustodyReservesInterruptedRecovery(t *testing.T) {
	for _, free := range []int{2, 3} {
		t.Run(strconv.Itoa(free), func(t *testing.T) {
			a, anchor, path := anchorFixture(t)
			first, _, prior, key := publishForAnchor(t, initialAnchor(), 1)
			if _, err := a.CommitPublished(initialAnchor(), first, testName, key, testLimits()); err != nil {
				t.Fatal(err)
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			dir, journalPath, publication, key := publishForAnchor(t, prior.Next, 1)
			f := recoveryFixture{anchor: anchor, anchorPath: path, journal: dir, journalPath: journalPath,
				expected: prior.Next, next: publication.Next, authority: key}
			custody, name := nearCapacityCustody(t, f, free)
			original, before := readFile(t, name), f.bytes(t)
			open := func(auth CustodyRecoveryAuthorizer) *LocalCustody {
				t.Helper()
				b, err := OpenLocalCustody(custody, testEnrollment(), auth)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = b.Close() })
				return b
			}
			b := open(nil)
			got, err := custodyCommit(f, stopBeforeFinish{b})
			requireNoCustodyResult(t, got, err)
			if closeErr := b.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if free == 2 {
				if !errors.Is(err, ErrFull) || !bytes.Equal(original, readFile(t, name)) {
					t.Fatal("admitted an intent without recovery capacity", err)
				}
				requireSameRecoveryBytes(t, before, f.bytes(t))
				if head, err := ResumeCustodiedAnchor(open(nil), anchor); err != nil || head != prior.Next {
					t.Fatal("capacity refusal blocked the prior head", err)
				}
				return
			}
			if !errors.Is(err, ErrCommitUncertain) || !errors.Is(err, unix.EIO) {
				t.Fatal("failed to interrupt before finish", err)
			}
			retained := f.bytes(t)
			auth := &testRecoveryAuthorizer{decision: strings.Repeat("b", 64)}
			b = open(auth)
			if _, err := ResumeCustodiedAnchor(b, anchor); !errors.Is(err, ErrCustodyPending) {
				t.Fatal("resume crossed pending intent", err)
			}
			plan, err := PlanCustodiedRecovery(b, anchor, dir)
			if err != nil {
				t.Fatal(err)
			}
			head, err := ApplyCustodiedRecovery(b, anchor, dir, plan.SHA256)
			if err != nil || head != publication.Next || auth.calls != 1 || auth.request.PlanSHA256 != plan.SHA256 {
				t.Fatal("reserved approval and completion failed", err)
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if head, err := ResumeCustodiedAnchor(open(nil), anchor); err != nil || head != publication.Next {
				t.Fatal("recovered head not durable", err)
			}
			requireSameRecoveryBytes(t, retained, f.bytes(t))
			final := readFile(t, name)
			enrollment, err := custodyEnrollment(testEnrollment())
			if err != nil {
				t.Fatal(err)
			}
			tip, err := scanCustody(final, enrollment)
			if err != nil || tip.count != MaxCustodyRecords || !bytes.HasPrefix(final, original) {
				t.Fatal("wrong final record count or altered history", err)
			}
		})
	}
}
