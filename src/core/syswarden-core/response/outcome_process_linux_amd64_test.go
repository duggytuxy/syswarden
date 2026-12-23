//go:build linux && amd64

package response

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

// Only synthetic verifier inputs cross this local test pipe. The child
// receives no writer receipt, private key, peer frame or expected result.
type outcomeRecipientInput struct {
	Request                                   Request
	Trust                                     capsule.Trust
	ApprovalSHA256, HeadSHA256, CapsuleSHA256 string
	Incident                                  IncidentPins
	UnrelatedSHA256                           string
	InspectionSHA256                          [5]string
	Count                                     int
	At                                        int64
	Name                                      string
	Journal                                   v5.JournalExportContext
	Selected                                  incident.EvaluationPin
	Sources                                   []string
	Records                                   []v5.ResolvedIncidentRecord
}

const (
	outcomeAccepted = 41
	outcomeRefused  = 42
)

// Compare the entire private result without emitting its contents.
func outcomeDigest(t *testing.T, r OutcomeReview) string {
	t.Helper()
	type step struct {
		Event Event
		At    int64
	}
	var timeline []step
	for _, s := range r.Timeline {
		timeline = append(timeline, step(s))
	}
	data, err := json.Marshal([]any{r.Kind, r.History, r.Explanation, r.Evidence, timeline, r.RestoredAtOrAfterExpiry})
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint(data)
}

func TestOutcomeRecipientProcess(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_OUTCOME_CHILD") != "1" {
		return
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	var in outcomeRecipientInput
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &in) != nil || in.Count < 2 || in.Count > len(in.InspectionSHA256) {
		t.Fatal("invalid verifier inputs")
	}
	v := OfflineReview{Request: in.Request, Trust: in.Trust, ApprovalSHA256: in.ApprovalSHA256,
		HeadSHA256: in.HeadSHA256, CapsuleSHA256: in.CapsuleSHA256}
	basis := incident.ResponseBasis{Directory: os.NewFile(4, "journal"), Name: in.Name, Trust: in.Journal,
		Selected: in.Selected, Evaluations: []incident.EvaluationPin{in.Selected}, RequiredNativeSources: in.Sources, Records: in.Records}
	files := make([]*os.File, in.Count)
	for i := range files {
		files[i] = os.NewFile(uintptr(6+i), "inspection")
	}
	report, err := v.VerifyReceivedOutcome(os.NewFile(3, "attempt"), os.NewFile(5, "capsule"), basis, files, func() (OutcomePins, time.Time, error) {
		return OutcomePins{IncidentPins: in.Incident, ApprovalSHA256: in.ApprovalSHA256, HeadSHA256: in.HeadSHA256,
			CapsuleSHA256: in.CapsuleSHA256, UnrelatedSHA256: in.UnrelatedSHA256, InspectionSHA256: in.InspectionSHA256}, time.Unix(in.At, 0), nil
	})
	if err != nil {
		requireNoOutcome(t, report, err)
		os.Exit(outcomeRefused)
	}
	if _, err := io.WriteString(os.Stdout, outcomeDigest(t, report)); err != nil {
		t.Fatal(err)
	}
	os.Exit(outcomeAccepted)
}

func checkOutcomeRecipient(t *testing.T, c *outcomeCase, expected string) {
	t.Helper()
	v, b := c.verifier, c.view.Basis
	in := outcomeRecipientInput{Request: v.Request, Trust: v.Trust, ApprovalSHA256: v.ApprovalSHA256,
		HeadSHA256: v.HeadSHA256, CapsuleSHA256: v.CapsuleSHA256, Incident: c.pins.IncidentPins,
		UnrelatedSHA256: c.pins.UnrelatedSHA256, InspectionSHA256: c.pins.InspectionSHA256, Count: len(c.files), At: c.at.Unix(),
		Name: b.Name, Journal: b.Trust, Selected: b.Selected, Sources: b.RequiredNativeSources, Records: b.Records}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestOutcomeRecipientProcess$")
	cmd.Env = []string{"SYSWARDEN_TEST_OUTCOME_CHILD=1", "GOMAXPROCS=1", "GORACE=halt_on_error=1 atexit_sleep_ms=0"}
	cmd.ExtraFiles = append([]*os.File{c.view.Directory, b.Directory, c.capsule}, c.files...)
	cmd.Stdin = bytes.NewReader(raw)
	want := outcomeAccepted
	if expected == "" {
		want = outcomeRefused
	}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != want || string(out) != expected {
		t.Fatalf("unexpected recipient result (%v), wanted exit %d and matching output", err, want)
	}
	r := c.view.Selection.History
	if got, err := Recover(c.view.Directory, r.plan, r.approvalHash, r.head); err != nil || got != r {
		t.Fatal("recipient changed the private history", err)
	}
}

func TestOutcomeRecipientDecisionAgreement(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		events  []Event
		history string
		late    bool
	}{
		{Block, []Event{Applied, Verified, Expired, RollbackStarted, RolledBack}, "rolled_back", true},
		{Isolate, []Event{Applied, Verified, RollbackStarted, RolledBack}, "rolled_back", false},
		{Quarantine, []Event{Applied, Verified}, "verified", false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			c := newOutcomeCase(t, tc.kind, tc.events...)
			display, err := c.view.Read(func() (IncidentAccess, error) { return c.access, nil })
			var frame IncidentFrame
			if err != nil || json.Unmarshal(display, &frame) != nil || len(frame.Lines) != 9 ||
				frame.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" ||
				!strings.HasPrefix(frame.Lines[7], "History "+tc.history+" /") {
				t.Fatal("missing authorized comparison", err)
			}
			evidence, err := c.verifier.VerifyReceived(c.view.Directory, c.capsule, frame.At)
			if err != nil || !evidence.Authentic || evidence.Complete || evidence.Observation != capsule.Redacted {
				t.Fatal("invalid redacted evidence", err)
			}
			expected := OutcomeReview{
				OfflineIncidentReport: OfflineIncidentReport{Evidence: evidence, History: tc.history, Explanation: frame.Lines[:6]},
				Kind:                  tc.kind, Timeline: c.timeline, RestoredAtOrAfterExpiry: tc.late,
			}
			checkOutcomeRecipient(t, c, outcomeDigest(t, expected))
		})
	}
}

func TestOutcomeRecipientRejectsUnboundEvidence(t *testing.T) {
	for _, change := range []string{"sources", "record", "head", "missing", "revoked", "stale", "capsule", "commitments", "repinned inspection"} {
		t.Run(change, func(t *testing.T) {
			c := newOutcomeCase(t, Block, Applied, Verified, RollbackStarted, RolledBack)
			switch change {
			case "sources":
				c.view.Basis.RequiredNativeSources = c.view.Basis.RequiredNativeSources[:1]
			case "record":
				c.view.Basis.Records = nil
			case "head":
				c.verifier.HeadSHA256 = c.pins.PlanSHA256
			case "missing":
				c.files = c.files[:3]
			case "revoked":
				c.verifier.Request.Grant.Revoked = true
			case "stale":
				c.at = time.Unix(c.verifier.Trust.Snapshot.FreshUntil, 0)
			case "capsule":
				raw := bytes.Clone(c.view.Capsule)
				raw[len(raw)-1] ^= 1
				c.capsule = receivedFixture(t, raw)
				c.verifier.CapsuleSHA256 = fingerprint(raw)
			case "commitments":
				full := signedReview(t, c.view.Directory, c.view.Request, c.view.Selection.History, WithCommitments)
				c.verifier.Trust = full.trust
				c.verifier.CapsuleSHA256 = fingerprint(full.raw)
				c.capsule = receivedFixture(t, full.raw)
			case "repinned inspection":
				raw, _, ok := readPrivateEvidence(c.files[3], maxOutcomeBytes)
				var doc outcomeDocument
				if !ok || json.Unmarshal(raw, &doc) != nil {
					t.Fatal("missing inspection")
				}
				doc.Inspection.At++
				raw, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				c.files[3] = receivedFixture(t, raw)
				c.pins.InspectionSHA256[3] = fingerprint(raw)
			}
			checkOutcomeRecipient(t, c, "")
		})
	}
}
