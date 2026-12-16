package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func alertBytes(t *testing.T, a alertFrame) []byte {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func alertExample(t *testing.T) alertFrame {
	t.Helper()
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-alert-review.json")
	if err != nil {
		t.Fatal(err)
	}
	var a alertFrame
	if json.Unmarshal(raw, &a) != nil || len(a.Lines) != 9 || !bytes.Equal(append(alertBytes(t, a), '\n'), raw) {
		t.Fatal("shared alert encoding changed")
	}
	return a
}

func attachAlert(t *testing.T, v *View, a alertFrame) {
	t.Helper()
	raw := alertBytes(t, a)
	if err := v.AttachAlert(raw, sha256.Sum256(raw), time.Unix(a.At, 0)); err != nil {
		t.Fatal(err)
	}
	clear(raw)
}

func alertView(t *testing.T, f frame, a alertFrame) *View {
	t.Helper()
	var v View
	update(t, &v, f)
	v.Key("enter")
	attachAlert(t, &v, a)
	v.Key("a")
	return &v
}

func TestAlertSharedContract(t *testing.T) {
	f, a := example(t), alertExample(t)
	v := alertView(t, f, a)
	now := time.Unix(a.At, 0)
	screen := v.Render(80, 24, now)
	for _, want := range []string{"READ ONLY", "Node: node", "Link: reachable", "Collected: ",
		"Current enforcement: unverified", strings.Join(a.Lines, "\n"), "a Toggle alert"} {
		if !strings.Contains(screen, want) {
			t.Fatal("missing alert detail", want)
		}
	}
	if strings.Count(screen, "Incident: ") != 1 || strings.Contains(screen, "Action: ") ||
		strings.Contains(screen, "Attempt: ") || strings.Contains(screen, "e Toggle evidence") {
		t.Fatal("alert panel duplicated the response detail")
	}
	for _, key := range []string{"e", "enter", "down", "apply", "rollback", "approve"} {
		v.Key(key)
		if v.Render(80, 24, now) != screen {
			t.Fatal("unavailable command changed alert detail")
		}
	}
	v.Key("a")
	if s := v.Render(80, 24, now); !strings.Contains(s, "Action: unavailable") || strings.Contains(s, a.Lines[1]) {
		t.Fatal("toggle failed to restore the original selection")
	}
	v.Key("a")
	screen = v.Render(80, 24, time.Unix(f.Rows[0].Until, 0))
	if !strings.Contains(screen, "Report: stale | Link: unknown") || !strings.Contains(screen, a.Lines[2]) {
		t.Fatal("historical alert altered live freshness")
	}
}

func TestAlertAndEvidenceMinimumTerminal(t *testing.T) {
	f, p := evidenceExample(t)
	a := alertExample(t)
	r := &f.Rows[0]
	r.Cluster, r.Node, r.Epoch = strings.Repeat("c", 128), strings.Repeat("n", 128), strings.Repeat("e", 128)
	r.Incident, r.Action, r.Attempt = a.Incident, strings.Repeat("a", 128), strings.Repeat("t", 128)
	r.Report, r.Reachability, r.Cached, r.Reason, r.Until = "stale", "unknown", true, "disconnected", 0
	p.Cluster, p.Node, p.Epoch, p.Incident, p.Action, p.Attempt = r.Cluster, r.Node, r.Epoch, r.Incident, r.Action, r.Attempt
	a.Cluster, a.Node, a.Epoch = r.Cluster, r.Node, r.Epoch
	a.Lines[3] = "Aa0 ._=/:-" + strings.Repeat("x", 70)
	a.Until = p.Until - 1
	v := evidenceView(t, f, p)
	attachAlert(t, v, a)
	for _, key := range []string{"a", "e", "a"} {
		v.Key(key)
		screen := v.Render(80, 24, time.Unix(a.At, 0))
		lines := strings.Split(screen, "\n")
		if len(lines) > 24 || !strings.Contains(screen, "stale/cache | Link: unknown") ||
			!strings.Contains(screen, "Current enforcement: unverified") ||
			!strings.Contains(screen, "disconnected") || !strings.Contains(screen, "a Toggle alert") ||
			!strings.Contains(screen, "e Toggle evidence") || strings.Count(screen, "Incident: ") != 1 ||
			strings.Contains(screen, strings.Join(a.Lines, "\n")) != (key == "a") ||
			strings.Contains(screen, "Observation: redacted") != (key == "e") {
			t.Fatal("panels overlapped or hid peer state or navigation")
		}
		for _, line := range lines {
			if len(line) > 80 || strings.ContainsAny(line, "\x1b\t\r") {
				t.Fatal("unsafe or clipped line")
			}
		}
	}
	now := time.Unix(a.Until, 0)
	v.Render(20, 10, now)
	v.Key("e")
	if s := v.Render(80, 24, now); strings.Contains(s, "a Toggle alert") || !strings.Contains(s, "Observation: redacted") {
		t.Fatal("alert expiry changed independent evidence")
	}
}

func TestAlertClearsOnChange(t *testing.T) {
	for _, change := range []string{"selection", "pause", "refresh", "paused refresh", "invalid refresh",
		"invalidate", "clock rollback", "expiry", "frame expiry"} {
		t.Run(change, func(t *testing.T) {
			f, a := example(t), alertExample(t)
			other := f.Rows[0]
			other.Node = "other"
			f.Rows = append(f.Rows, other)
			if change == "frame expiry" {
				a.Until = a.At + maxAge
			}
			v := alertView(t, f, a)
			now := time.Unix(a.At, 0)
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
				f.At, f.Revision = a.At, f.Revision+1
				update(t, v, f)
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
				now = time.Unix(min(a.Until, f.At+maxAge), 0)
				if !strings.Contains(v.Render(80, 24, now.Add(-time.Nanosecond)), a.Lines[1]) {
					t.Fatal("alert expired before the exclusive deadline")
				}
				v.Render(10, 5, now)
			}
			v.Key("a")
			raw := alertBytes(t, a)
			if v.alert.Lines != nil || v.showAlert || v.AttachAlert(raw, sha256.Sum256(raw), now) == nil {
				t.Fatal("expired or withdrawn alert survived the change")
			}
		})
	}
}

func TestAlertRequiresMatchingDetail(t *testing.T) {
	a := alertExample(t)
	raw := alertBytes(t, a)
	for _, selection := range []string{"list", "different incident"} {
		f := example(t)
		if selection == "different incident" {
			f, _ = evidenceExample(t)
		}
		var v View
		update(t, &v, f)
		if selection == "different incident" {
			v.Key("enter")
		}
		if v.AttachAlert(raw, sha256.Sum256(raw), time.Unix(a.At, 0)) == nil {
			t.Fatal("alert attached to", selection)
		}
	}
}

func TestAlertRejectsSubstitution(t *testing.T) {
	f, a := example(t), alertExample(t)
	raw := alertBytes(t, a)
	add := func(s string) []byte { return append([]byte("{"+s+","), raw[1:]...) }
	rejected := map[string][]byte{
		"wrong pin": raw, "zero pin": raw, "empty": nil, "oversize": make([]byte, 2049),
		"malformed":  raw[:len(raw)-1],
		"trailing":   append(bytes.Clone(raw), '\n'),
		"case alias": bytes.Replace(raw, []byte("Scope"), []byte("scope"), 1),
		"duplicate":  add("\"Revision\":1"), "extra": add("\"Extra\":0"),
	}
	for name, modify := range map[string]func(*alertFrame){
		"schema":          func(x *alertFrame) { x.Schema = "other" },
		"scope":           func(x *alertFrame) { x.Scope = strings.Repeat("f", 64) },
		"malformed scope": func(x *alertFrame) { x.Scope = "invalid" },
		"zero scope":      func(x *alertFrame) { x.Scope = strings.Repeat("0", 64) },
		"revision":        func(x *alertFrame) { x.Revision++ },
		"cluster":         func(x *alertFrame) { x.Cluster = "other" },
		"node":            func(x *alertFrame) { x.Node = "other" },
		"epoch":           func(x *alertFrame) { x.Epoch = "other" },
		"old":             func(x *alertFrame) { x.At = f.At - 1 },
		"future":          func(x *alertFrame) { x.At++ },
		"expired":         func(x *alertFrame) { x.Until = x.At },
		"excess lifetime": func(x *alertFrame) { x.Until = x.At + maxAge + 1 },
		"wrong incident":  func(x *alertFrame) { x.Incident = "evaluation." + strings.Repeat("e", 64) },
		"wrong prefix":    func(x *alertFrame) { x.Incident = strings.TrimPrefix(x.Incident, "evaluation.") },
		"zero incident": func(x *alertFrame) {
			x.Incident = "evaluation." + strings.Repeat("0", 64)
			x.Lines[0] = "Incident: " + strings.Repeat("0", 64)
		},
		"event label":    func(x *alertFrame) { x.Lines[1] = strings.Repeat("a", 64) },
		"decision label": func(x *alertFrame) { x.Lines[2] = x.Lines[1] },
		"zero event":     func(x *alertFrame) { x.Lines[1] = "Event: " + strings.Repeat("0", 64) },
		"upper decision": func(x *alertFrame) { x.Lines[2] = "Decision: " + strings.Repeat("D", 64) },
		"enforcement":    func(x *alertFrame) { x.Lines[8] = "Enforcement: verified" },
		"missing line":   func(x *alertFrame) { x.Lines = x.Lines[:8] },
		"extra line":     func(x *alertFrame) { x.Lines = append(x.Lines, "extra") },
		"empty line":     func(x *alertFrame) { x.Lines[4] = "" },
		"long line":      func(x *alertFrame) { x.Lines[4] = strings.Repeat("x", 81) },
		"line break":     func(x *alertFrame) { x.Lines[4] = "x\ny" },
		"escape":         func(x *alertFrame) { x.Lines[4] = "\x1b[2J" },
		"non-ASCII":      func(x *alertFrame) { x.Lines[4] = "\u00e9" },
	} {
		x := a
		x.Lines = slices.Clone(a.Lines)
		modify(&x)
		rejected[name] = alertBytes(t, x)
	}
	for name, data := range rejected {
		t.Run(name, func(t *testing.T) {
			v := alertView(t, f, a)
			expected := sha256.Sum256(data)
			if name == "wrong pin" {
				expected[0] ^= 1
			}
			if name == "zero pin" {
				expected = [32]byte{}
			}
			if v.AttachAlert(data, expected, time.Unix(a.At, 0)) == nil || v.showAlert || v.alert.Lines != nil {
				t.Fatal("invalid attachment accepted or previous alert retained")
			}
		})
	}
}
