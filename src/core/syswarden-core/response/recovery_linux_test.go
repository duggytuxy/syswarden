package response

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestRecoverReviewedHistoricalEvidence(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			d := privateDir(t, "")
			q := attempt(t, kind)
			q.Grant.ValidUntil = testStart + 20
			r, err := Begin(d, q, q.Inspection.ObservedAt)
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range []Event{Applied, Verified} {
				review, err := RecoverReviewed(d, q, r.ApprovalDigest(), r.Head(), testStart+7200)
				if err != nil || review.Head() != r.Head() || review.State() != r.State() || review.deadline != q.Grant.ValidUntil {
					t.Fatal("late review lost historical facts", err)
				}
				o := observe(r, event)
				if got, err := Record(d, review, o); !errors.Is(err, ErrTransition) || got != (Receipt{}) {
					t.Fatal("review authorized an append")
				}
				r, err = Record(d, r, o)
				if err != nil {
					t.Fatal(err)
				}
			}
			review, err := RecoverReviewed(d, q, r.ApprovalDigest(), r.Head(), r.at)
			if err != nil || review.observed != r.observed || review.State() != "verified" {
				t.Fatal("exact review boundary refused", err)
			}
		})
	}
}

func TestRecoverReviewedRejectsChangedSelection(t *testing.T) {
	d := privateDir(t, "")
	q := attempt(t, Isolate)
	initial, err := Begin(d, q, q.Inspection.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Record(d, initial, observe(initial, Applied))
	if err != nil {
		t.Fatal(err)
	}
	reject := func(request Request, approval, head string, now int64) {
		t.Helper()
		if got, err := RecoverReviewed(d, request, approval, head, now); err == nil || got != (Receipt{}) {
			t.Fatal("unbound selection released history")
		}
	}
	reject(q, r.approvalHash, "", r.at)
	reject(q, "", r.head, r.at)
	reject(q, r.planHash, r.head, r.at)
	reject(q, r.approvalHash, initial.head, r.at)
	reject(q, r.approvalHash, r.head, r.at-1)
	reject(q, r.approvalHash, r.head, maxPlanTime+1)
	for name, change := range map[string]func(*Request){
		"revoked signer":   func(v *Request) { v.Trust.Revoked = true },
		"revoked approver": func(v *Request) { v.Grant.Revoked = true },
		"playbook":         func(v *Request) { v.PlanSignature = nil },
		"approval":         func(v *Request) { v.ApprovalSignature = nil },
		"attempt":          func(v *Request) { v.Trust.Expected.AttemptID = "another" },
		"incident":         func(v *Request) { v.Trust.Expected.IncidentSHA256 = fingerprint(nil) },
		"preconditions":    func(v *Request) { v.Inspection.PreconditionsSHA256 = fingerprint(nil) },
		"start":            func(v *Request) { v.Inspection.ObservedAt++ },
		"deadline":         func(v *Request) { v.Grant.ValidUntil = testStart + 30 },
	} {
		t.Run(name, func(t *testing.T) {
			v := q
			change(&v)
			if name == "start" || name == "deadline" {
				if _, err := v.authorize(v.Inspection.ObservedAt); err != nil {
					t.Fatal("alternative request must pass signature verification", err)
				}
			}
			if got, err := RecoverReviewed(d, v, r.approvalHash, r.head, r.at); err == nil || got != (Receipt{}) {
				t.Fatal("changed request released history")
			}
		})
	}
	empty := privateDir(t, "")
	if got, err := RecoverReviewed(empty, q, r.approvalHash, r.head, r.at); !errors.Is(err, ErrHistory) || got != (Receipt{}) {
		t.Fatal("missing history recovered")
	}
	if entries, err := empty.ReadDir(-1); err != nil || len(entries) != 0 {
		t.Fatal("review created history", err)
	}
}

func TestInspectAcknowledgementExactBoundaries(t *testing.T) {
	d := privateDir(t, "")
	q := attempt(t, Block)
	r, err := Begin(d, q, q.Inspection.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(d.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	name := slot(r.plan)
	read := func() []byte {
		t.Helper()
		data, err := root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	check := func(previous Receipt, proposed Observation, now int64, want AppendState) {
		t.Helper()
		before := read()
		got, err := InspectAcknowledgement(d, previous, proposed, now)
		if got != want || (err != nil) != (want == "") || !bytes.Equal(before, read()) {
			t.Fatal("diagnostic changed history or reported the wrong boundary", got, err)
		}
	}
	o := observe(r, Applied)
	review, err := RecoverReviewed(d, q, r.approvalHash, r.head, o.At)
	if err != nil {
		t.Fatal(err)
	}
	check(Receipt{}, o, o.At, "")
	check(r, o, o.At-1, "")
	check(r, observe(r, Verified), o.At, "")
	check(review, o, o.At, PreviousOnly)
	next, err := Record(d, r, o)
	if err != nil {
		t.Fatal(err)
	}
	check(r, o, o.At, ProposedPresent)
	check(review, o, o.At, ProposedPresent)
	conflict := o
	conflict.EvidenceSHA256 = fingerprint([]byte("different observation"))
	check(r, conflict, o.At, "")
	if _, err := Recover(d, r.plan, r.approvalHash, r.head); !errors.Is(err, ErrHistory) {
		t.Fatal("diagnostic advanced the protected head")
	}
	proposed := observe(next, Verified)
	if _, err := Record(d, next, proposed); err != nil {
		t.Fatal(err)
	}
	check(r, o, proposed.At, "")
	check(next, proposed, proposed.At, ProposedPresent)
	data := read()
	if err := root.WriteFile(name, data[:len(data)-1], 0600); err != nil {
		t.Fatal(err)
	}
	check(next, proposed, proposed.At, "")
	if got, err := InspectAcknowledgement(privateDir(t, ""), r, o, o.At); err == nil || got != "" {
		t.Fatal("missing log reported as a previous receipt")
	}
}
