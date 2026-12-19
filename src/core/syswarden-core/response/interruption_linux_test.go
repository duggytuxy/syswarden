package response

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"syswarden-core/capsule"
)

const responseChildExit = 23

func TestResponseInterruptedWriter(t *testing.T) {
	kind := os.Getenv("SYSWARDEN_TEST_RESPONSE_KIND")
	if kind == "" {
		return
	}
	// Reopen the protected prefix using the parent's exact synthetic plan.
	// No observation receipt or signing authority crosses the process boundary.
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, MaxPlanBytes+1))
	var plan Plan
	if err != nil || len(raw) > MaxPlanBytes || json.Unmarshal(raw, &plan) != nil || plan.Kind != kind {
		t.Fatal("invalid writer fixture")
	}
	canonical, err := EncodePlan(plan)
	if err != nil || !bytes.Equal(raw, canonical) {
		t.Fatal("noncanonical writer fixture")
	}
	d := os.NewFile(3, "synthetic-ledger")
	r, err := Recover(d, plan, os.Getenv("SYSWARDEN_TEST_APPROVAL"), os.Getenv("SYSWARDEN_TEST_HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	event := Event(os.Getenv("SYSWARDEN_TEST_RESPONSE_EVENT"))
	if _, err := Record(d, r, observe(r, event)); err != nil {
		t.Fatal(err)
	}
	os.Exit(responseChildExit) // No receipt reaches the parent.
}

func interruptWriter(t *testing.T, d *os.File, previous Receipt, event Event) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestResponseInterruptedWriter$")
	raw, err := EncodePlan(previous.plan)
	if err != nil {
		t.Fatal(err)
	}
	child.Stdin = bytes.NewReader(raw)
	child.ExtraFiles = []*os.File{d}
	child.Env = []string{
		"GOMAXPROCS=2", "GORACE=halt_on_error=1 atexit_sleep_ms=0",
		"SYSWARDEN_TEST_RESPONSE_KIND=" + previous.plan.Kind, "SYSWARDEN_TEST_RESPONSE_EVENT=" + string(event),
		"SYSWARDEN_TEST_APPROVAL=" + previous.ApprovalDigest(), "SYSWARDEN_TEST_HEAD=" + previous.Head(),
	}
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != responseChildExit || ctx.Err() != nil {
		t.Fatalf("writer failed to reach the interruption boundary: %v, %s", err, output)
	}
}

// Exercise one process exit per legal Record transition. This does not
// establish durability across power loss or a crash during synchronization.
func TestResponseInterruptedAcknowledgement(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			q := attempt(t, kind)
			check := func(prefix []Event, events ...Event) {
				from := "pending"
				if len(prefix) != 0 {
					from = string(prefix[len(prefix)-1])
				}
				for _, event := range events {
					t.Run(from+"_to_"+string(event), func(t *testing.T) {
						checkInterruptedAppend(t, q, prefix, event)
					})
				}
			}
			check(nil, Applied, Failed, Partial)
			check([]Event{Applied}, Verified, Failed, Partial)
			if kind != Quarantine {
				check(nil, Expired)
				check([]Event{Applied}, Expired, RollbackStarted)
				check([]Event{Applied, Verified}, Expired, RollbackStarted)
				check([]Event{Applied, Verified, Expired}, RollbackStarted)
				check([]Event{Partial}, RollbackStarted)
				check([]Event{Applied, Verified, RollbackStarted}, RolledBack, Failed)
			}
		})
	}
}

func checkInterruptedAppend(t *testing.T, q Request, prefix []Event, event Event) {
	t.Helper()
	d := privateDir(t, "")
	previous, err := Begin(d, q, q.Inspection.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range prefix {
		previous, err = Record(d, previous, observe(previous, step))
		if err != nil {
			t.Fatal("preparing history", step, err)
		}
	}
	root, err := os.OpenRoot(d.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	name := slot(previous.plan)
	before, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	// Pin the exact proposal before starting the child. Neither replay nor
	// the bytes found after reopening may supply the next head.
	proposed := observe(previous, event)
	raw, err := json.Marshal(proposed)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte("syswarden.response-record.v1\x00"), raw...))
	expectedHead := hex.EncodeToString(sum[:])
	frame := append(raw, '\n')
	want := append(bytes.Clone(before), frame...)
	if state, err := InspectAcknowledgement(d, previous, proposed, proposed.At); err != nil || state != PreviousOnly {
		t.Fatal("unwritten observation reported present", err)
	}

	interruptWriter(t, d, previous, event)
	fresh := privateDir(t, d.Name())
	if state, err := InspectAcknowledgement(fresh, previous, proposed, proposed.At); err != nil || state != ProposedPresent {
		t.Fatal("committed observation missing", err)
	}
	if got, err := RecoverReviewed(fresh, q, previous.ApprovalDigest(), previous.Head(), proposed.At); !errors.Is(err, ErrHistory) || got != (Receipt{}) {
		t.Fatal("outdated head accepted", err)
	}
	if got, err := Record(fresh, previous, proposed); !errors.Is(err, ErrHistory) || got != (Receipt{}) {
		t.Fatal("stale receipt allowed a duplicate append", err)
	}
	got, err := RecoverReviewed(fresh, q, previous.ApprovalDigest(), expectedHead, proposed.At)
	if err != nil || got.Head() != expectedHead || !got.reviewOnly || got.phase != event || got.at != proposed.At {
		t.Fatal("independent next head failed review", err)
	}
	checkInterruptedEvidence(t, previous, proposed, got)

	next := RollbackStarted
	switch event {
	case Applied:
		next = Verified
	case RollbackStarted:
		next = RolledBack
	}
	if r, err := Record(fresh, got, observe(got, next)); !errors.Is(err, ErrTransition) || r != (Receipt{}) {
		t.Fatal("review authorized an append", err)
	}
	if previous.plan.Kind == Quarantine {
		restore := observe(got, RollbackStarted)
		if state, err := InspectAcknowledgement(fresh, got, restore, restore.At); !errors.Is(err, ErrTransition) || state != "" {
			t.Fatal("quarantine accepted a rollback proposal", err)
		}
	}
	if after, err := root.ReadFile(name); err != nil || !bytes.Equal(after, want) {
		t.Fatal("expected exactly one new observation", err)
	}
	checkInterruptedFrames(t, q, previous, proposed, expectedHead, before, frame)
}

func checkInterruptedEvidence(t *testing.T, previous Receipt, proposed Observation, got Receipt) {
	t.Helper()
	state := string(proposed.Event)
	observed, rollback := proposed, Observation{}
	result := capsule.Observation{Status: capsule.NotApplicable}
	if proposed.Event == RollbackStarted || previous.phase == RollbackStarted {
		observed, rollback = previous.observed, proposed
		result.Status = capsule.Missing
		if proposed.Event == RollbackStarted {
			state = "partial"
		}
		if proposed.Event == RolledBack {
			result = capsule.Observation{Status: capsule.Present, StateSHA256: previous.plan.BeforeSHA256, EvidenceSHA256: proposed.EvidenceSHA256}
		}
	}
	if got.State() != state || got.observed != observed || got.rollback != rollback {
		t.Fatal("replay changed the recorded outcome")
	}
	observation := capsule.Observation{Status: capsule.Present, StateSHA256: observed.StateSHA256, EvidenceSHA256: observed.EvidenceSHA256}
	for _, redact := range []bool{false, true} {
		if redact {
			observation = capsule.Observation{Status: capsule.Redacted}
			if result.Status == capsule.Present {
				result = capsule.Observation{Status: capsule.Redacted}
			}
		}
		e, err := got.Evidence(redact)
		if err != nil || e.State != state || e.InputSHA256 != got.Head() || e.PlanSHA256 != previous.PlanDigest() ||
			e.ApprovalSHA256 != previous.ApprovalDigest() || e.ExpiresAt != previous.deadline || e.EffectExpiresAt != previous.plan.EffectExpiresAt ||
			e.Observation != observation || e.RollbackResult != result {
			t.Fatal("evidence changed after interruption", redact, err)
		}
	}
}

// Model a short write on a separate private copy. Even complete JSON without
// its final newline must remain untouched for independent reconciliation.
func checkInterruptedFrames(t *testing.T, q Request, previous Receipt, proposed Observation, head string, before, frame []byte) {
	t.Helper()
	d := privateDir(t, "")
	root, err := os.OpenRoot(d.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	name := slot(previous.plan)
	for _, cut := range []int{1, len(frame) / 2, len(frame) - 1} {
		torn := append(bytes.Clone(before), frame[:cut]...)
		if err := root.WriteFile(name, torn, 0600); err != nil {
			t.Fatal(err)
		}
		fresh := privateDir(t, d.Name())
		if state, err := InspectAcknowledgement(fresh, previous, proposed, proposed.At); !errors.Is(err, ErrHistory) || state != "" {
			t.Fatal("partial frame classified as a complete boundary", cut, err)
		}
		for _, pin := range []string{previous.Head(), head} {
			if r, err := RecoverReviewed(fresh, q, previous.ApprovalDigest(), pin, proposed.At); !errors.Is(err, ErrHistory) || r != (Receipt{}) {
				t.Fatal("partial frame accepted during review", cut, err)
			}
		}
		if r, err := Record(fresh, previous, proposed); !errors.Is(err, ErrHistory) || r != (Receipt{}) {
			t.Fatal("appended over partial frame", cut, err)
		}
		if after, err := root.ReadFile(name); err != nil || !bytes.Equal(after, torn) {
			t.Fatal("partial frame modified", cut, err)
		}
	}
}
