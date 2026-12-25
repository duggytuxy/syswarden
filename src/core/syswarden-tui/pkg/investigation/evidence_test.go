package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func proofBytes(t *testing.T, p responseProof) []byte {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func evidenceExample(t *testing.T) (frame, responseProof) {
	t.Helper()
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-response-review.json")
	if err != nil {
		t.Fatal(err)
	}
	var p responseProof
	if json.Unmarshal(data, &p) != nil || !bytes.Equal(append(proofBytes(t, p), '\n'), data) {
		t.Fatal("response review encoding changed")
	}
	f := example(t)
	r := &f.Rows[0]
	r.Incident, r.Action, r.Attempt = "incident", "action", "attempt"
	r.Head, r.History, r.EffectUntil = strings.Repeat("b", 64), "verified", f.At+50
	return f, p
}

func evidenceView(t *testing.T, f frame, p responseProof) *View {
	t.Helper()
	var v View
	update(t, &v, f)
	v.Key("enter")
	raw := proofBytes(t, p)
	if err := v.AttachEvidence(raw, sha256.Sum256(raw), time.Unix(p.At, 0)); err != nil {
		t.Fatal(err)
	}
	v.Key("e")
	return &v
}

func TestEvidenceSharedContract(t *testing.T) {
	f, p := evidenceExample(t)
	v := evidenceView(t, f, p)
	now := time.Unix(p.At, 0)
	screen := v.Render(80, 24, now)
	for _, want := range []string{"READ ONLY", "Node: node", "Incident: incident", "History: verified",
		"Kind: temporary_network_block", "Observation: redacted", "Rollback: not_applicable",
		"Evidence availability: incomplete", "Current enforcement: unverified", "Approval deadline:", "Review expires:"} {
		if !strings.Contains(screen, want) {
			t.Fatal("missing", want)
		}
	}
	for _, key := range []string{"approve", "apply", "rollback", "enter", "delete"} {
		v.Key(key)
		if v.Render(80, 24, now) != screen {
			t.Fatal("unexpected action or selection change")
		}
	}
	v.Key("e")
	if s := v.Render(80, 24, now); !strings.Contains(s, "Action: action") || strings.Contains(s, "Observation:") {
		t.Fatal("toggle did not restore the investigation detail")
	}
	v.Key("e")
	if s := v.Render(80, 24, time.Unix(p.ApprovalUntil, 0)); !strings.Contains(s, "Approval expired:") || !strings.Contains(s, "Report: stale") {
		t.Fatal("approval or report expiry hidden")
	}
	if s := v.Render(80, 24, time.Unix(p.EffectUntil, 0)); !strings.Contains(s, "Deadline elapsed") || !strings.Contains(s, "History: verified") {
		t.Fatal("effect expiry altered history")
	}
	v.Render(20, 10, time.Unix(p.Until, 0))
	if v.proof != (responseProof{}) || v.showEvidence {
		t.Fatal("resize concealed the exclusive review deadline")
	}
}

func TestEvidenceOfflineLayoutAndFrameExpiry(t *testing.T) {
	f, p := evidenceExample(t)
	r := &f.Rows[0]
	r.Report, r.Reason, r.Reachability, r.Cached, r.Until = "stale", "disconnected", "unknown", true, 0
	r.Node, r.Cluster, r.Epoch, r.Incident = strings.Repeat("n", 128), strings.Repeat("c", 128), strings.Repeat("e", 128), strings.Repeat("i", 128)
	p.Node, p.Cluster, p.Epoch, p.Incident = r.Node, r.Cluster, r.Epoch, r.Incident
	p.Until = p.At + maxAge
	v := evidenceView(t, f, p)
	screen := v.Render(80, 24, time.Unix(f.At+maxAge-1, 0))
	lines := strings.Split(screen, "\n")
	if len(lines) > 24 || !strings.Contains(screen, "stale/cache") || !strings.Contains(screen, "disconnected") || !strings.Contains(screen, "Observation: redacted") {
		t.Fatal("offline review or height")
	}
	for _, line := range lines {
		if len(line) > 80 || strings.ContainsAny(line, "\x1b\t\r") {
			t.Fatal("unsafe or clipped line")
		}
	}
	at := time.Unix(f.At+maxAge, 0)
	v.Render(80, 24, at)
	raw := proofBytes(t, p)
	if v.showEvidence || v.proof != (responseProof{}) || v.AttachEvidence(raw, sha256.Sum256(raw), at) == nil {
		t.Fatal("sidecar outlived its frame")
	}
}

func TestEvidenceClearsOnChange(t *testing.T) {
	for _, change := range []string{"leave detail", "refresh", "pause", "paused refresh", "invalidate", "clock rollback"} {
		t.Run(change, func(t *testing.T) {
			f, p := evidenceExample(t)
			v := evidenceView(t, f, p)
			switch change {
			case "leave detail":
				v.Key("esc")
			case "pause":
				v.Key("p")
			case "refresh", "paused refresh":
				if change == "paused refresh" {
					v.Key("p")
				}
				f.At = p.At
				f.Revision++
				update(t, v, f)
				if v.Paused() {
					v.Key("p")
				}
			case "invalidate":
				v.Invalidate()
			case "clock rollback":
				v.Render(20, 10, time.Unix(p.At-1, 0))
			}
			v.Key("e")
			raw := proofBytes(t, p)
			if v.proof != (responseProof{}) || v.showEvidence || v.AttachEvidence(raw, sha256.Sum256(raw), time.Unix(p.At, 0)) == nil {
				t.Fatal("evidence survived a changed selection or authorization")
			}
		})
	}
}

func TestEvidenceRejectsSubstitution(t *testing.T) {
	f, p := evidenceExample(t)
	base := string(proofBytes(t, p))
	replace := func(from, to string) string { return strings.Replace(base, from, to, 1) }
	for name, wire := range map[string]string{
		"zero digest": base, "wrong digest": base, "empty": "", "oversized": strings.Repeat("x", 2049),
		"whitespace": base + "\n", "trailing": base + "{}",
		"duplicate":             replace("{", `{"Revision":1,`),
		"extra":                 replace("{", `{"Extra":0,`),
		"case alias":            replace("Scope", "scope"),
		"schema":                replace("v1", "v2"),
		"scope":                 replace(p.Scope, strings.Repeat("c", 64)),
		"revision":              replace(`"Revision":1`, `"Revision":2`),
		"old":                   replace("1800000020", "1799999999"),
		"future":                replace("1800000020", "1800000021"),
		"expired":               replace("1800000060", "1800000020"),
		"excess lifetime":       replace("1800000060", "1800000111"),
		"cluster":               replace("lab", "other"),
		"node":                  replace("node", "other"),
		"epoch":                 replace("first", "other"),
		"incident":              replace("incident", "other"),
		"action":                replace("action", "other"),
		"attempt":               replace("attempt", "other"),
		"head":                  replace(p.Head, strings.Repeat("c", 64)),
		"history":               replace("verified", "applied"),
		"kind":                  replace(p.Kind, "other"),
		"observation":           replace("redacted", "not_applicable"),
		"rollback":              replace("not_applicable", "present"),
		"approval":              replace("1800000030", "0"),
		"approval after effect": replace("1800000030", "1800000051"),
		"effect":                replace("1800000050", "1800000051"),
		"complete":              replace("false", "true"),
	} {
		t.Run(name, func(t *testing.T) {
			v := evidenceView(t, f, p)
			raw := []byte(wire)
			expected := sha256.Sum256(raw)
			if name == "wrong digest" {
				expected[0] ^= 1
			}
			if name == "zero digest" {
				expected = [32]byte{}
			}
			if v.AttachEvidence(raw, expected, time.Unix(p.At, 0)) == nil || v.showEvidence || v.proof != (responseProof{}) {
				t.Fatal("invalid review accepted or prior evidence retained")
			}
		})
	}
}

func TestEvidenceHistory(t *testing.T) {
	f, p := evidenceExample(t)
	for _, test := range []struct {
		history, observation, rollback string
		complete, valid                bool
	}{
		{"pending", "missing", "not_applicable", false, true},
		{"pending", "redacted", "not_applicable", false, false},
		{"applied", "present", "not_applicable", true, true},
		{"verified", "missing", "not_applicable", false, false},
		{"partial", "redacted", "missing", false, true},
		{"failed", "present", "missing", false, true},
		{"failed", "present", "redacted", false, false},
		{"rolled_back", "redacted", "redacted", false, true},
		{"rolled_back", "present", "present", true, true},
		{"rolled_back", "present", "redacted", false, false},
		{"rolled_back", "present", "not_applicable", true, false},
		{"expired", "present", "not_applicable", true, false},
	} {
		r, q := f.Rows[0], p
		r.History, q.History = test.history, test.history
		q.Observation, q.Rollback, q.Complete = test.observation, test.rollback, test.complete
		q.Kind = "temporary_outbound_isolation"
		if q.valid(f, r, p.At) != test.valid {
			t.Fatal("unexpected availability", test)
		}
	}
	r := f.Rows[0]
	r.History, p.History, p.At = "expired", "expired", p.EffectUntil
	if !p.valid(f, r, p.At) {
		t.Fatal("expired outcome refused at deadline")
	}
	r.EffectUntil, p.EffectUntil = 0, 0
	if p.valid(f, r, p.At) {
		t.Fatal("temporary response without deadline")
	}
	p.Kind = "artifact_quarantine"
	if p.valid(f, r, p.At) {
		t.Fatal("expired quarantine")
	}
	r.History, p.History = "verified", "verified"
	if !p.valid(f, r, p.At) {
		t.Fatal("quarantine without a deadline refused")
	}
	r.History, p.History, p.Rollback = "rolled_back", "rolled_back", "redacted"
	if p.valid(f, r, p.At) {
		t.Fatal("unsupported quarantine rollback")
	}
}

func TestEvidenceMinimumTerminal(t *testing.T) {
	f, p := evidenceExample(t)
	r := &f.Rows[0]
	r.Cluster = strings.Repeat("c", 128)
	r.Node = strings.Repeat("n", 128)
	r.Epoch = strings.Repeat("e", 128)
	r.Incident = strings.Repeat("i", 128)
	p.Cluster, p.Node, p.Epoch, p.Incident = r.Cluster, r.Node, r.Epoch, r.Incident
	r.Report, r.Reachability, r.Clock, r.Reason = "unavailable", "unknown", "unknown", "missing_report"
	r.Until, r.Collected = 0, 0
	p.Kind = "temporary_outbound_isolation"
	v := evidenceView(t, f, p)
	screen := v.Render(80, 24, time.Unix(p.At, 0))
	lines := strings.Split(screen, "\n")
	if len(lines) > 24 || !strings.Contains(screen, "Report: unavailable | Link: unknown") || !strings.Contains(screen, "e Toggle evidence") {
		t.Fatal("historical view lost peer state or navigation")
	}
	for _, line := range lines {
		if len(line) > 80 {
			t.Fatal("historical view exceeds minimum width")
		}
	}
}

func TestEvidenceCountdownNeverConfirmsEnforcement(t *testing.T) {
	f, p := evidenceExample(t)
	v := evidenceView(t, f, p)
	for _, step := range []struct {
		offset int64
		want   string
	}{
		{-2, "2s to deadline"}, {-1, "1s to deadline"}, {0, "Deadline elapsed, check cleanup"},
	} {
		screen := v.Render(80, 24, time.Unix(p.EffectUntil+step.offset, 0))
		for _, phrase := range []string{step.want, "History: verified", "Current enforcement: unverified"} {
			if !strings.Contains(screen, phrase) {
				t.Fatal("missing", phrase)
			}
		}
		if step.offset == 0 && strings.Contains(screen, "s to deadline") {
			t.Fatal("stale countdown")
		}
	}
}
