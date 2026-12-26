package response

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func TestIndependentApprovalAndDeadline(t *testing.T) {
	for _, initiator := range []bool{false, true} {
		d := privateDir(t, "")
		q := attempt(t, Block)
		pub, priv := testKey(t)
		q.Grant.PublicKey = pub
		q.Grant.ValidUntil = testStart + 20
		if initiator {
			q.Approval.ApproverID = q.Trust.Expected.InitiatorID
			q.Grant.ApproverID = q.Approval.ApproverID
		}
		msg, err := q.Approval.Message()
		if err != nil {
			t.Fatal(err)
		}
		q.ApprovalSignature = ed25519.Sign(priv, msg)
		r, err := Begin(d, q, testStart+10)
		if initiator {
			if !errors.Is(err, ErrApproval) {
				t.Fatal("valid self-approval accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := Recover(d, r.plan, r.approvalHash, r.head)
		if err != nil {
			t.Fatal(err)
		}
		e, err := recovered.Evidence(false)
		if err != nil || e.ExpiresAt != q.Grant.ValidUntil {
			t.Fatal("grant window extended", err)
		}
		o := observe(recovered, Applied)
		o.At = e.ExpiresAt
		if _, err := Record(d, recovered, o); !errors.Is(err, ErrTransition) {
			t.Fatal("late execution")
		}
	}
}

func TestOfflineEvidenceFromRecoveredReceipt(t *testing.T) {
	d := privateDir(t, "")
	r := beginFixture(t, d, Block)
	for _, event := range []Event{Applied, Verified, Expired} {
		o := observe(r, event)
		if event == Expired {
			o.StateSHA256 = r.plan.BeforeSHA256
		}
		next, err := Record(d, r, o)
		if err != nil {
			t.Fatal(err)
		}
		r = next
	}
	r, err := Recover(d, r.plan, r.approvalHash, r.head)
	if err != nil {
		t.Fatal(err)
	}
	e, err := r.Evidence(false)
	if err != nil || e.Observation.StateSHA256 != r.plan.BeforeSHA256 || e.State != "expired" {
		t.Fatal("lost expiry inspection", err)
	}
	root, rootKey := testKey(t)
	signer, private := testKey(t)
	snap := capsule.Snapshot{Identity: e.Identity, Scope: e.Scope, Signer: signer, Generation: 1, NotBefore: testStart,
		NotAfter: r.at + 1000, AsOf: r.at, FreshUntil: r.at + 100, Status: capsule.Active}
	message, err := capsule.SnapshotSigningMessage(snap)
	if err != nil {
		t.Fatal(err)
	}
	trust := capsule.Trust{Root: root, Snapshot: snap, SnapshotSHA256: fingerprint(message), Signature: ed25519.Sign(rootKey, message)}
	data, err := capsule.Sign(e, trust, r.at+1, private)
	if err != nil {
		t.Fatal(err)
	}
	result, err := capsule.Verify(data, e, trust, r.at+2)
	if err != nil || !result.Authentic || !result.Complete || !result.ApprovalExpired || !result.EffectExpired {
		t.Fatal("offline receipt mismatch", err)
	}
	redacted, err := r.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := capsule.Verify(data, redacted, trust, r.at+2); err == nil {
		t.Fatal("different disclosure accepted")
	}
}

func TestProjectionRejectsCrossNodeHistory(t *testing.T) {
	d := privateDir(t, "")
	r := beginFixture(t, d, Isolate)
	now := time.Unix(r.at, 0).UTC()
	e := v5.NodeStateInventoryEntry{Identity: r.plan.Identity, ReportState: v5.Present,
		CurrentReachability: "reachable", CollectedAt: now.Format(time.RFC3339)}
	e.ClockQuality = v5.NodeSnapshotFieldView{State: v5.Present, Reported: v5.Field{State: v5.Present, Value: "synchronized"}}
	a, err := projectSummary(e, false, now.Add(time.Minute), r, now)
	if err != nil || a.History != "pending" || a.Clock != "synchronized" || a.Head != r.head || a.Action != r.plan.ActionID {
		t.Fatal(err)
	}
	a, err = projectSummary(e, false, now, r, now)
	if err != nil || a.Report != v5.Stale || a.Clock != "unknown" || a.Reachability != "unknown" {
		t.Fatal("expired source revived")
	}
	e.Identity.Epoch = "replacement"
	if _, err := projectSummary(e, false, now.Add(time.Minute), r, now); err == nil {
		t.Fatal("history crossed an epoch")
	}
	if _, err := ProjectInvestigation(fingerprint(nil), 1, now, []Selection{{Peer: peerread.Row{}}}); err == nil {
		t.Fatal("uninitialized row accepted")
	}
}

func TestInvestigationWireAgreement(t *testing.T) {
	// The independent terminal module consumes this same canonical fixture.
	now := time.Unix(testStart, 0).UTC()
	e := v5.NodeStateInventoryEntry{Identity: v5.NodeIdentity{ClusterID: "lab", NodeID: "node", Epoch: "first"},
		ReportState: v5.Present, CurrentReachability: "reachable", CollectedAt: now.Format(time.RFC3339)}
	item, err := projectSummary(e, false, now.Add(30*time.Second), Receipt{}, now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(investigation{Schema: "syswarden.investigation.v1", Scope: strings.Repeat("a", 64), Revision: 1, At: testStart, Rows: []summary{item}})
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile("../../../../testdata/contracts/v5-investigation.json")
	if err != nil || !bytes.Equal(append(data, '\n'), golden) {
		t.Fatal("different consumer frame", err)
	}
}

func TestApprovalBoundedByFiveMinutes(t *testing.T) {
	q := attempt(t, Quarantine)
	plan := q.Trust.Expected
	plan.ExpiresAt = testStart + 3600
	q.Document, q.PlanSignature, q.Trust = signPlanFixture(t, plan)
	q.Inspection.PlanSHA256 = q.Trust.PlanSHA256
	q.Approval.PlanSHA256 = q.Trust.PlanSHA256
	pub, key := testKey(t)
	q.Grant.PublicKey = pub
	msg, err := q.Approval.Message()
	if err != nil {
		t.Fatal(err)
	}
	q.ApprovalSignature = ed25519.Sign(key, msg)
	d := privateDir(t, "")
	r, err := Begin(d, q, testStart+10)
	if err != nil {
		t.Fatal(err)
	}
	e, err := r.Evidence(false)
	if err != nil || e.ExpiresAt != q.Approval.ApprovedAt+300 {
		t.Fatal("approval silently extended by plan", err)
	}
	o := observe(r, Applied)
	o.At = e.ExpiresAt
	if _, err := Record(d, r, o); !errors.Is(err, ErrTransition) {
		t.Fatal("accepted operation after approval expiry")
	}
	for _, first := range []byte{0, 1} {
		bad := make(ed25519.PublicKey, ed25519.PublicKeySize)
		bad[0] = first
		if acceptedKey(bad) {
			t.Fatal("missing or neutral key accepted")
		}
	}
}
