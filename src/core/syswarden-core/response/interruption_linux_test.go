package response

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

const responseChildExit = 23

func TestResponseInterruptedWriter(t *testing.T) {
	kind := os.Getenv("SYSWARDEN_TEST_RESPONSE_KIND")
	if kind == "" {
		return
	}
	// The parent passes only its temporary ledger directory on descriptor 3.
	d := os.NewFile(3, "synthetic-ledger")
	r, err := Recover(d, playbookFixture(kind, testStart), os.Getenv("SYSWARDEN_TEST_APPROVAL"), os.Getenv("SYSWARDEN_TEST_HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Record(d, r, observe(r, Applied)); err != nil {
		t.Fatal(err)
	}
	os.Exit(responseChildExit) // No receipt reaches the parent.
}

// This exercises process exit after a committed observation. It does not
// establish durability across power loss or a crash during synchronization.
func TestResponseInterruptedAcknowledgement(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			d := privateDir(t, "")
			q := attempt(t, kind)
			previous, err := Begin(d, q, q.Inspection.ObservedAt)
			if err != nil {
				t.Fatal(err)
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
			proposed := observe(previous, Applied)
			raw, err := json.Marshal(proposed)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(append([]byte("syswarden.response-record.v1\x00"), raw...))
			expectedHead := hex.EncodeToString(sum[:])
			want := append(append(before, raw...), '\n')

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestResponseInterruptedWriter$")
			child.ExtraFiles = []*os.File{d}
			child.Env = []string{"GOMAXPROCS=2", "SYSWARDEN_TEST_RESPONSE_KIND=" + kind,
				"SYSWARDEN_TEST_APPROVAL=" + previous.ApprovalDigest(), "SYSWARDEN_TEST_HEAD=" + previous.Head()}
			var exit *exec.ExitError
			if err := child.Run(); !errors.As(err, &exit) || exit.ExitCode() != responseChildExit || ctx.Err() != nil {
				t.Fatal("writer failed to reach the interruption boundary", err)
			}

			fresh := privateDir(t, d.Name())
			if state, err := InspectAcknowledgement(fresh, previous, proposed, proposed.At); err != nil || state != ProposedPresent {
				t.Fatal("committed observation missing", err)
			}
			if got, err := RecoverReviewed(fresh, q, previous.ApprovalDigest(), previous.Head(), proposed.At); !errors.Is(err, ErrHistory) || got != (Receipt{}) {
				t.Fatal("outdated head accepted", err)
			}
			got, err := RecoverReviewed(fresh, q, previous.ApprovalDigest(), expectedHead, proposed.At)
			if err != nil || got.Head() != expectedHead || got.observed != proposed {
				t.Fatal("independent next head failed review", err)
			}
			if after, err := root.ReadFile(name); err != nil || !bytes.Equal(after, want) {
				t.Fatal("expected exactly one new observation", err)
			}
		})
	}
}
