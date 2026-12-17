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

func responseBytes(t *testing.T, p responseFrame) []byte {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func responseExample(t *testing.T) responseFrame {
	t.Helper()
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-response-incident.json")
	if err != nil {
		t.Fatal(err)
	}
	var p responseFrame
	if json.Unmarshal(data, &p) != nil || len(p.Lines) != 9 || !bytes.Equal(append(responseBytes(t, p), '\n'), data) {
		t.Fatal("linked response encoding changed")
	}
	return p
}

func attachResponse(t *testing.T, v *View, p responseFrame) {
	t.Helper()
	raw := responseBytes(t, p)
	if err := v.AttachResponse(raw, sha256.Sum256(raw), time.Unix(p.At, 0)); err != nil {
		t.Fatal(err)
	}
	clear(raw)
}

func TestResponseSharedContract(t *testing.T) {
	f, proof := evidenceExample(t)
	p := responseExample(t)
	now := time.Unix(p.At, 0)
	v := evidenceView(t, f, proof)
	attachResponse(t, v, p)
	if v.proof != (responseProof{}) || v.showEvidence {
		t.Fatal("prior proof or visibility retained")
	}
	detail := v.Render(80, 24, now)
	if !strings.Contains(detail, "Action: action") || strings.Contains(detail, p.Lines[0]) {
		t.Fatal("response opened without the evidence key")
	}
	v.Key("e")
	screen := v.Render(80, 24, now)
	for _, want := range []string{"READ ONLY", "Node: node", "Current enforcement: unverified",
		strings.Join(p.Lines, "\n"), "History is not proof of current protection.", "e Toggle evidence"} {
		if !strings.Contains(screen, want) {
			t.Fatal("missing response detail", want)
		}
	}
	for _, key := range []string{"enter", "down", "a", "approve", "apply", "rollback", "delete"} {
		v.Key(key)
		if v.Render(80, 24, now) != screen {
			t.Fatal("unexpected response action or selection change")
		}
	}
	v.Key("e")
	if v.Render(80, 24, now) != detail {
		t.Fatal("evidence key failed to restore detail")
	}
	raw := proofBytes(t, proof)
	if v.AttachEvidence(raw, sha256.Sum256(raw), now) != nil || v.response.Lines != nil {
		t.Fatal("proof did not replace linked evidence")
	}
	v.Key("e")
	if !strings.Contains(v.Render(80, 24, now), "Observation: redacted") {
		t.Fatal("proof unavailable after replacement")
	}
	if v.AttachResponse(nil, [32]byte{}, now) == nil || v.proof != (responseProof{}) || v.showEvidence {
		t.Fatal("failed response delivery retained proof")
	}
	attachResponse(t, v, p)
	v.Key("e")
	if v.AttachEvidence(nil, [32]byte{}, now) == nil || v.response.Lines != nil || v.showEvidence {
		t.Fatal("failed proof delivery retained response")
	}
}

func TestResponseAlertLayout(t *testing.T) {
	f, _ := evidenceExample(t)
	p, a := responseExample(t), alertExample(t)
	r := &f.Rows[0]
	r.Cluster, r.Node, r.Epoch = strings.Repeat("c", 128), strings.Repeat("n", 128), strings.Repeat("e", 128)
	r.Report, r.Reachability, r.Cached, r.Reason, r.Until = "stale", "unknown", true, "disconnected", 0
	r.Incident = a.Incident
	a.Cluster, a.Node, a.Epoch = r.Cluster, r.Node, r.Epoch
	p.Subject, p.Until = r.responseSubject(f.Scope), a.Until-1
	v := alertView(t, f, a)
	attachResponse(t, v, p)
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
		for _, key := range []string{"e", "a"} {
			v.Key(key)
			screen := v.Render(size[0], size[1], time.Unix(p.At, 0))
			lines := strings.Split(screen, "\n")
			if len(lines) > size[1] || !strings.Contains(screen, "stale/cache | Link: unknown") ||
				!strings.Contains(screen, "disconnected") || !strings.Contains(screen, "a Toggle alert") ||
				!strings.Contains(screen, "e Toggle evidence") ||
				strings.Contains(screen, strings.Join(a.Lines, "\n")) != (key == "a") ||
				strings.Contains(screen, strings.Join(p.Lines, "\n")) != (key == "e") {
				t.Fatal("panels overlapped or hid peer state or navigation", size, key)
			}
			for _, line := range lines {
				if len(line) > size[0] || strings.ContainsAny(line, "\x1b\t\r") {
					t.Fatal("unsafe or clipped line", size)
				}
			}
		}
	}
	v.Render(10, 5, time.Unix(p.Until, 0))
	v.Key("e")
	if s := v.Render(80, 24, time.Unix(p.Until, 0)); strings.Contains(s, "e Toggle evidence") || !strings.Contains(s, a.Lines[1]) {
		t.Fatal("response expiry changed independent alert")
	}
}

func TestResponseRequiresSelectedHistory(t *testing.T) {
	for _, change := range []string{"list", "absent", "cluster", "node", "epoch", "incident", "action", "attempt",
		"head", "history", "deadline", "expired early", "missing deadline"} {
		t.Run(change, func(t *testing.T) {
			f, _ := evidenceExample(t)
			p := responseExample(t)
			r := &f.Rows[0]
			switch change {
			case "absent":
				f = example(t)
				p.Subject = f.Rows[0].responseSubject(f.Scope)
			case "cluster":
				r.Cluster = "other"
			case "node":
				r.Node = "other"
			case "epoch":
				r.Epoch = "other"
			case "incident":
				r.Incident = "other"
			case "action":
				r.Action = "other"
			case "attempt":
				r.Attempt = "other"
			case "head":
				r.Head = strings.Repeat("c", 64)
			case "history":
				r.History = "applied"
				p.Lines[7] = strings.Replace(p.Lines[7], "verified", r.History, 1)
			case "deadline":
				r.EffectUntil++
			case "expired early":
				r.History = "expired"
				p.Lines[7] = strings.Replace(p.Lines[7], "verified", r.History, 1)
				p.Subject = r.responseSubject(f.Scope)
			case "missing deadline":
				r.EffectUntil = 0
				p.Subject = r.responseSubject(f.Scope)
			}
			var v View
			update(t, &v, f)
			if change != "list" {
				v.Key("enter")
			}
			raw := responseBytes(t, p)
			if v.AttachResponse(raw, sha256.Sum256(raw), time.Unix(p.At, 0)) == nil {
				t.Fatal("response attached outside the authorized detail")
			}
		})
	}
}

func TestResponseWithdrawal(t *testing.T) {
	for _, change := range []string{"selection", "pause", "refresh", "paused refresh", "invalid refresh",
		"invalidate", "clock rollback", "expiry", "frame expiry"} {
		t.Run(change, func(t *testing.T) {
			f, _ := evidenceExample(t)
			p := responseExample(t)
			other := f.Rows[0]
			other.Node = "other"
			f.Rows = append(f.Rows, other)
			if change == "frame expiry" {
				p.Until = p.At + maxAge
			}
			var v View
			update(t, &v, f)
			v.Key("enter")
			attachResponse(t, &v, p)
			v.Key("e")
			now := time.Unix(p.At, 0)
			switch change {
			case "selection":
				v.Key("esc")
				v.Key("down")
				v.Key("enter")
			case "pause":
				v.Key("p")
			case "refresh", "paused refresh":
				if change == "paused refresh" {
					v.Key("p")
				}
				f.At, f.Revision = p.At, f.Revision+1
				update(t, &v, f)
				if v.Paused() {
					v.Key("p")
				}
			case "invalid refresh":
				if v.Replace(nil, [32]byte{}, f.Scope, now) == nil {
					t.Fatal("invalid update accepted")
				}
			case "invalidate":
				v.Invalidate()
			case "clock rollback":
				v.Render(10, 5, now.Add(-time.Second))
			case "expiry", "frame expiry":
				now = time.Unix(min(p.Until, f.At+maxAge), 0)
				s := v.Render(80, 24, now.Add(-time.Nanosecond))
				if !strings.Contains(s, p.Lines[1]) || !strings.Contains(s, "Report: stale") {
					t.Fatal("historical detail or live freshness lost before deadline")
				}
				v.Render(10, 5, now)
			}
			v.Key("e")
			raw := responseBytes(t, p)
			if v.response.Lines != nil || v.showEvidence || v.AttachResponse(raw, sha256.Sum256(raw), now) == nil {
				t.Fatal("expired or withdrawn response survived the change")
			}
		})
	}
}

func TestResponseRejectsSubstitution(t *testing.T) {
	f, _ := evidenceExample(t)
	p := responseExample(t)
	base := string(responseBytes(t, p))
	replace := func(from, to string) string {
		t.Helper()
		if !strings.Contains(base, from) {
			t.Fatal("fixture changed", from)
		}
		return strings.Replace(base, from, to, 1)
	}
	for name, wire := range map[string]string{
		"wrong pin": base, "zero pin": base, "empty": "", "oversized": strings.Repeat("x", 2049),
		"trailing": base + "\n", "malformed": base[:len(base)-1],
		"duplicate":       replace("{", `{"Revision":1,`),
		"extra":           replace("{", `{"Extra":0,`),
		"case alias":      replace("Subject", "subject"),
		"schema":          replace(p.Schema, "syswarden.response-review.v1"),
		"scope":           replace(p.Scope, strings.Repeat("b", 64)),
		"subject":         replace(p.Subject, strings.Repeat("c", 64)),
		"revision":        replace(`"Revision":1`, `"Revision":2`),
		"old":             replace("1800000020", "1799999999"),
		"future":          replace("1800000020", "1800000021"),
		"expired":         replace("1800000060", "1800000020"),
		"excess lifetime": replace("1800000060", "1800000111"),
		"missing line":    replace(`"`+p.Lines[3]+`",`, ""),
		"extra line":      replace("]}", `,"extra"]}`),
		"line order":      replace(p.Lines[1], p.Lines[2]),
		"line break":      replace(p.Lines[3], p.Lines[3]+`\n`),
		"escape":          replace(p.Lines[3], p.Lines[3]+`\u001b[2J`),
		"long line":       replace("block", strings.Repeat("x", 81)),
		"clock":           replace("Clock unknown", "Clock invalid"),
		"receipt":         replace("2026-01-01", "2026-02-31"),
		"decision":        replace("block", "custom"),
		"claims":          replace("Missing claims 0", "Missing claims 256"),
		"degradation":     replace("Degraded true", "Degraded false"),
		"playbook":        replace(p.Lines[6], "Playbook custom"),
		"quarantine":      replace(p.Lines[6], "Playbook artifact_quarantine"),
		"history":         replace("History verified", "History applied"),
		"observation":     replace("Observation redacted", "Observation present"),
		"claim":           replace("Current protection unverified", "Current protection verified"),
	} {
		t.Run(name, func(t *testing.T) {
			var v View
			update(t, &v, f)
			v.Key("enter")
			attachResponse(t, &v, p)
			v.Key("e")
			raw := []byte(wire)
			expected := sha256.Sum256(raw)
			if name == "wrong pin" {
				expected[0] ^= 1
			}
			if name == "zero pin" {
				expected = [32]byte{}
			}
			if v.AttachResponse(raw, expected, time.Unix(p.At, 0)) == nil || v.showEvidence || v.response.Lines != nil {
				t.Fatal("invalid review accepted or prior response retained")
			}
		})
	}
}
