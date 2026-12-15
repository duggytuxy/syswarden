package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const matchedWire = `{"schema":"syswarden.enforcement.v1","scope":"nft-input-ingress","captured_unix_ms":1800000000000,"generation":42,"input":"matched","ingress":"matched"}`

func replacePeers(t *testing.T, v *EnforcementView, f frame, now time.Time) {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Replace(data, sha256.Sum256(data), f.Scope, now); err != nil {
		t.Fatal(err)
	}
}

func enforcementExample(t *testing.T, wire string, now time.Time) (*EnforcementView, frame, EnforcementSelection) {
	t.Helper()
	f := example(t)
	f.At = now.Unix()
	r := &f.Rows[0]
	r.Collected, r.Until = f.At, f.At+60
	r.Incident, r.Action, r.Attempt = "incident", "action", "attempt"
	r.History, r.Head = "verified", strings.Repeat("b", 64)
	var sample enforcementReceipt
	if err := json.Unmarshal([]byte(wire), &sample); err != nil {
		t.Fatal(err)
	}
	s := EnforcementSelection{
		EarliestUnixMS: min(now.UnixMilli(), sample.Captured),
		Scope:          f.Scope, Revision: f.Revision, Cluster: r.Cluster,
		Node: r.Node, Epoch: r.Epoch, Digest: sha256.Sum256([]byte(wire)),
	}
	other := *r
	other.Node = "other"
	f.Rows = append(f.Rows, other)
	var v EnforcementView
	replacePeers(t, &v, f, now)
	if err := v.ReplaceEnforcement([]byte(wire), s, now); err != nil {
		t.Fatal(err)
	}
	return &v, f, s
}

func checkStructure(t *testing.T, v *EnforcementView, now time.Time, want string) {
	t.Helper()
	screen := v.Render(80, 24, now)
	lines := strings.Split(screen, "\n")
	if len(lines) < 2 || len(lines) > 24 || !strings.HasPrefix(lines[1], "Selected nftables structure: "+want) {
		t.Fatalf("want %s in bounded view, got %q", want, screen)
	}
	if len(lines[1]) > 80 || strings.ContainsAny(lines[1], "\x1b\r\t") {
		t.Fatalf("unsafe structure line %q", lines[1])
	}
	detail := want != "unknown" && want != "stale"
	if strings.Contains(lines[1], "input ") != detail || strings.Contains(lines[1], "ingress ") != detail {
		t.Fatalf("unexpected layer visibility %q", lines[1])
	}
}

func TestEnforcementSharedContract(t *testing.T) {
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-enforcement.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Wire   string `json:"wire"`
		Now    int64  `json:"now_unix_ms"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal("missing enforcement vectors", err)
	}
	for _, vector := range vectors {
		now := time.UnixMilli(vector.Now)
		v, _, selection := enforcementExample(t, vector.Wire, now)
		checkStructure(t, v, now, vector.Status)
		v.Key("enter")
		checkStructure(t, v, now, vector.Status)
		screen := v.Render(80, 24, now)
		if !strings.Contains(screen, "History: verified") || !strings.Contains(screen, "Current enforcement: unverified") {
			t.Fatal("structure displaced historical outcome or enforcement warning")
		}
		var r enforcementReceipt
		if err := json.Unmarshal([]byte(vector.Wire), &r); err != nil {
			t.Fatal(err)
		}
		if vector.Now < r.Captured {
			checkStructure(t, v, time.UnixMilli(r.Captured), "unknown")
			if err := deliverObservation(v, selection, vector.Wire, time.UnixMilli(r.Captured)); err != nil {
				t.Fatal(err)
			}
			checkStructure(t, v, time.UnixMilli(r.Captured), "unknown")
		} else if vector.Status != "unknown" && vector.Status != "stale" {
			want := fmt.Sprintf("input %s, ingress %s | %ds", r.Input, r.Ingress, (vector.Now-r.Captured)/1000)
			if !strings.Contains(screen, want) {
				t.Fatal("wrong layer or age", want)
			}
		}
	}
}

func TestEnforcementRejectsInvalidWire(t *testing.T) {
	replace := func(old, next string) string { return strings.Replace(matchedWire, old, next, 1) }
	for name, wire := range map[string]string{
		"empty":               "",
		"oversized":           strings.Repeat("x", 513),
		"whitespace":          matchedWire + "\n",
		"trailing":            matchedWire + "{}",
		"unknown field":       replace("{", `{"extra":true,`),
		"duplicate":           replace("{", `{"generation":42,`),
		"alias":               replace(`"input"`, `"Input"`),
		"escape":              replace("matched", `match\u0065d`),
		"reordered":           replace(`"input":"matched","ingress":"matched"`, `"ingress":"matched","input":"matched"`),
		"schema":              replace("v1", "v2"),
		"scope":               replace("nft-input-ingress", "different"),
		"zero time":           replace("1800000000000", "0"),
		"time overflow":       replace("1800000000000", "253402300800000"),
		"generation overflow": replace("42", "4294967296"),
		"zero generation":     replace("42", "0"),
		"null":                replace("42", "null"),
		"missing field":       replace(`,"ingress":"matched"`, ""),
		"unknown generation":  strings.ReplaceAll(matchedWire, "matched", "unknown"),
		"absent generation":   strings.ReplaceAll(replace(`"generation":42,`, ""), "matched", "unknown"),
		"mixed unknown":       replace("matched", "unknown"),
		"layer":               replace("matched", "allowed"),
		"escape control":      replace("matched", `bad\u001b[2J`),
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte(wire)
			if r, err := decodeEnforcement(data, sha256.Sum256(data)); err == nil || r != (enforcementReceipt{}) {
				t.Fatal("invalid observation accepted or disclosed")
			}
		})
	}
}

func TestEnforcementInvalidReadClearsSelection(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, name := range []string{"scope", "revision", "cluster", "node", "epoch", "digest", "denied", "invalid"} {
		t.Run(name, func(t *testing.T) {
			v, _, s := enforcementExample(t, matchedWire, now)
			v.Key("p")
			data := []byte(matchedWire)
			switch name {
			case "scope":
				s.Scope = strings.Repeat("c", 64)
			case "revision":
				s.Revision++
			case "cluster":
				s.Cluster = "other"
			case "node":
				s.Node = "other"
			case "epoch":
				s.Epoch = "other"
			case "digest":
				s.Digest[0] ^= 1
			case "denied":
				data = nil
			case "invalid":
				data = append(data, ' ')
				s.Digest = sha256.Sum256(data)
			}
			if v.ReplaceEnforcement(data, s, now) == nil || v.receipt != (enforcementReceipt{}) ||
				!strings.Contains(v.Render(80, 24, now), "Snapshot unavailable") {
				t.Fatal("failed authorization or invalid delivery retained data")
			}
		})
	}
}

func TestEnforcementPauseAndExpiry(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, paused := range []bool{false, true} {
		v, f, s := enforcementExample(t, matchedWire, now)
		later := []byte(strings.Replace(matchedWire, "1800000000000", "1800000001000", 1))
		if paused {
			v.Key("p")
			f.Revision++
			replacePeers(t, v, f, now)
			s.Revision++
			s.Digest = sha256.Sum256(later)
			if err := v.ReplaceEnforcement(later, s, now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			checkStructure(t, v, now.Add(29999*time.Millisecond), "unknown")
		} else {
			checkStructure(t, v, now.Add(29999*time.Millisecond), "matched")
		}
		checkStructure(t, v, now.Add(30*time.Second), "stale")
		if paused {
			v.Key("p")
			checkStructure(t, v, now.Add(30*time.Second), "unknown")
			if v.ReplaceEnforcement(later, s, now.Add(30*time.Second)) == nil {
				t.Fatal("receipt attached to a frame dropped during pause")
			}
		}
	}
}

func TestEnforcementNavigationAndRefresh(t *testing.T) {
	now := time.Unix(1800000000, 0)
	v, f, s := enforcementExample(t, matchedWire, now)
	for _, key := range []string{"enter", "down", "apply", "rollback", "esc"} {
		v.Key(key)
		checkStructure(t, v, now, "matched")
	}
	for _, key := range []string{"down", "up"} {
		v.Key(key)
		checkStructure(t, v, now, "unknown")
	}
	if err := v.ReplaceEnforcement([]byte(matchedWire), s, now); err != nil {
		t.Fatal(err)
	}
	f.Revision++
	replacePeers(t, v, f, now)
	checkStructure(t, v, now, "unknown")
	s.Revision++
	if err := v.ReplaceEnforcement([]byte(matchedWire), s, now); err != nil {
		t.Fatal(err)
	}
	v.Key("p")
	f.Revision++
	f.Rows[0].Epoch = "new"
	replacePeers(t, v, f, now)
	if v.receipt != (enforcementReceipt{}) || !strings.Contains(v.Render(80, 24, now), "Snapshot unavailable") {
		t.Fatal("paused epoch change retained selection")
	}
}

func TestEnforcementClockRollbackDuringResize(t *testing.T) {
	now := time.Unix(1800000000, 0)
	v, _, _ := enforcementExample(t, matchedWire, now)
	v.Render(20, 10, now.Add(time.Millisecond))
	if !strings.Contains(v.Render(80, 24, now), "Snapshot unavailable") || v.receipt != (enforcementReceipt{}) {
		t.Fatal("subsecond rollback retained observation")
	}
}

func deliverObservation(v *EnforcementView, s EnforcementSelection, wire string, now time.Time) error {
	data := []byte(wire)
	s.Digest = sha256.Sum256(data)
	return v.ReplaceEnforcement(data, s, now)
}

func TestEnforcementRejectsEarlierAndConflictingCaptures(t *testing.T) {
	now := time.Unix(1800000000, 0)
	newer := strings.Replace(matchedWire, "1800000000000", "1800000010000", 1)
	missing := strings.ReplaceAll(newer, "matched", "missing")
	unknown := strings.ReplaceAll(strings.Replace(newer, "42", "0", 1), "matched", "unknown")
	received := now.Add(10 * time.Second)
	delayed := now.Add(11 * time.Second)

	for _, name := range []string{"unknown", "missing", "paused", "refresh", "invalidate", "navigation"} {
		t.Run(name, func(t *testing.T) {
			v, f, s := enforcementExample(t, matchedWire, now)
			wire, status := missing, "unavailable"
			if name == "unknown" {
				wire, status = unknown, "unknown"
			}
			if name == "paused" {
				v.Key("p")
			}
			if err := deliverObservation(v, s, wire, received); err != nil {
				t.Fatal(err)
			}
			if v.Paused() {
				v.Key("p")
			} else {
				checkStructure(t, v, received, status)
			}
			switch name {
			case "navigation":
				v.Key("down")
				other := s
				other.Node = f.Rows[1].Node
				if err := deliverObservation(v, other, matchedWire, delayed); err != nil {
					t.Fatal("one node affected another node's ordering")
				}
				v.Key("up")
			case "invalidate", "refresh":
				if name == "invalidate" {
					v.Invalidate()
				}
				f.Revision++
				s.Revision++
				replacePeers(t, v, f, delayed)
			}
			// A rejected delivery must not remove the pin. Try a conflict
			// in a fresh frame, then reauthorize the exact accepted bytes.
			for _, rejected := range []string{matchedWire, newer} {
				if deliverObservation(v, s, rejected, delayed) == nil || v.receipt != (enforcementReceipt{}) ||
					!strings.Contains(v.Render(80, 24, delayed), "Snapshot unavailable") {
					t.Fatal("a delayed or conflicting capture survived")
				}
				f.Revision++
				s.Revision++
				replacePeers(t, v, f, delayed)
			}
			if err := deliverObservation(v, s, wire, delayed); err != nil {
				t.Fatal("identical authorized capture rejected", err)
			}
			checkStructure(t, v, delayed, status)
			checkStructure(t, v, received.Add(30*time.Second), "stale")
		})
	}
}

func TestEnforcementOrderingBound(t *testing.T) {
	var v EnforcementView
	s := EnforcementSelection{EarliestUnixMS: 1, Scope: strings.Repeat("a", 64), Cluster: "lab", Node: "node", Digest: sha256.Sum256([]byte(matchedWire))}
	for i := range maxPeers {
		s.Epoch = fmt.Sprintf("epoch-%d", i)
		if !v.acceptCapture(s, &enforcementReceipt{Captured: 100}) {
			t.Fatal("new epoch rejected within the ordering limit")
		}
	}
	s.Epoch = "additional"
	if v.acceptCapture(s, &enforcementReceipt{Captured: 101}) {
		t.Fatal("unbounded receipt history")
	}
	s.Epoch = "epoch-0"
	if v.acceptCapture(s, &enforcementReceipt{Captured: 99}) || !v.acceptCapture(s, &enforcementReceipt{Captured: 101}) {
		t.Fatal("a full history lost or froze a known selection")
	}
}

func TestEnforcementTrustedTimeBound(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, bound := range []int64{0, -1, now.UnixMilli() + 1} {
		v, _, s := enforcementExample(t, matchedWire, now)
		s.EarliestUnixMS = bound
		if deliverObservation(v, s, matchedWire, now) == nil || !strings.Contains(v.Render(80, 24, now), "Snapshot unavailable") {
			t.Fatal("missing or untrusted capture bound retained data")
		}
	}

	v, f, s := enforcementExample(t, matchedWire, now)
	s.EarliestUnixMS = now.Add(-30 * time.Second).UnixMilli()
	if err := deliverObservation(v, s, matchedWire, now); err != nil {
		t.Fatal(err)
	}
	checkStructure(t, v, now, "stale")
	f.Revision++
	s.Revision++
	replacePeers(t, v, f, now)
	s.EarliestUnixMS = now.UnixMilli()
	if err := deliverObservation(v, s, matchedWire, now); err != nil {
		t.Fatal(err)
	}
	checkStructure(t, v, now, "stale")
	// A genuinely newer sample has its own conservative freshness limit.
	later := now.Add(time.Second)
	newer := strings.Replace(matchedWire, "1800000000000", "1800000001000", 1)
	s.EarliestUnixMS = later.Add(-29999 * time.Millisecond).UnixMilli()
	if err := deliverObservation(v, s, newer, later); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Render(80, 24, later), "ingress matched | 29s") {
		t.Fatal("age from the trusted collector bound was not displayed")
	}
	v.Key("p")
	checkStructure(t, v, later.Add(time.Millisecond), "stale")
}
