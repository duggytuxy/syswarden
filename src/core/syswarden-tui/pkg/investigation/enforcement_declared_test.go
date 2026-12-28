package investigation

import (
	"bytes"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"
)

func declaredSelection(t *testing.T, now time.Time, raw []byte) (*EnforcementView, EnforcementSelection) {
	t.Helper()
	f := example(t)
	f.At = now.Unix()
	r := &f.Rows[0]
	r.Collected, r.Until = f.At, f.At+60
	r.Incident, r.Action, r.Attempt = "incident", "action", "attempt"
	r.History, r.Head = "verified", strings.Repeat("b", 64)
	s := EnforcementSelection{Scope: f.Scope, Revision: f.Revision, Cluster: r.Cluster, Node: r.Node, Epoch: r.Epoch,
		EarliestUnixMS: now.UnixMilli(), IncludeForward: true, IncludeDeclared: true, Digest: sha256.Sum256(raw)}
	var v EnforcementView
	replacePeers(t, &v, f, now)
	return &v, s
}

func declaredExample(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-enforcement-declared.json")
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(data)
}

func TestDeclaredViewRequiresBothPermissionsAndFreshSelection(t *testing.T) {
	raw := declaredExample(t)
	now := time.Unix(1_800_000_000, 0)
	v, s := declaredSelection(t, now, raw)
	if err := v.ReplaceEnforcement(raw, s, now); err != nil {
		t.Fatal(err)
	}
	checkForwardLine(t, v, now, "NFT in matched | ingress matched | forward mismatch | rules matched | 0s")
	checkForwardLine(t, v, now.Add(30*time.Second), "NFT local: stale | forward stale | declared rules stale")
	for _, change := range []string{"rule permission", "forward permission", "different node", "v2", "duplicate", "missing", "contradiction", "alias", "unknown schema"} {
		t.Run(change, func(t *testing.T) {
			v, s := declaredSelection(t, now, raw)
			wire := string(raw)
			switch change {
			case "rule permission":
				s.IncludeDeclared = false
			case "forward permission":
				s.IncludeForward = false
			case "different node":
				s.Node += "2"
			case "v2":
				wire = forwardWire
			case "duplicate":
				wire = strings.Replace(wire, `"declared":`, `"declared":"matched","declared":`, 1)
			case "missing":
				wire = strings.Replace(wire, `,"declared":"matched"`, "", 1)
			case "contradiction":
				wire = strings.Replace(wire, `"input":"matched"`, `"input":"mismatch"`, 1)
			case "alias":
				wire = strings.Replace(wire, `"declared":`, `"Declared":`, 1)
			case "unknown schema":
				wire = strings.Replace(wire, "v3", "v4", 1)
			}
			s.Digest = sha256.Sum256([]byte(wire))
			if v.ReplaceEnforcement([]byte(wire), s, now) != ErrFrame || strings.Contains(v.Render(80, 24, now), "rules matched") {
				t.Fatal("invalid receipt survived")
			}
		})
	}
}

func TestDeclaredViewRetiresRulesOnPauseAndRejectsSameTimeConflict(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	raw := declaredExample(t)
	v, s := declaredSelection(t, now, raw)
	if err := v.ReplaceEnforcement(raw, s, now); err != nil {
		t.Fatal(err)
	}
	v.Key("p")
	if !v.Paused() {
		t.Fatal("pause did not take effect")
	}
	checkForwardLine(t, v, now, "NFT local: unknown | forward unknown | declared rules unknown")
	conflict := bytes.Replace(raw, []byte(`"declared":"matched"`), []byte(`"declared":"mismatch"`), 1)
	s.Digest = sha256.Sum256(conflict)
	if v.ReplaceEnforcement(conflict, s, now) != ErrFrame {
		t.Fatal("conflicting retry accepted")
	}
}

func TestDeclaredViewKeepsForwardingSeparateOnTableLoss(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	raw := declaredExample(t)
	for _, tc := range []struct {
		input, forward, declared string
		valid                    bool
	}{
		{"matched", "missing", "matched", true}, {"matched", "mismatch", "mismatch", true},
		{"mismatch", "mismatch", "mismatch", true}, {"missing", "missing", "missing", true},
		{"missing", "matched", "missing", false}, {"missing", "missing", "matched", false},
	} {
		wire := strings.NewReplacer(
			"\"input\":\"matched\"", "\"input\":\""+tc.input+"\"",
			"\"forward\":\"mismatch\"", "\"forward\":\""+tc.forward+"\"",
			"\"declared\":\"matched\"", "\"declared\":\""+tc.declared+"\"",
		).Replace(string(raw))
		v, s := declaredSelection(t, now, []byte(wire))
		err := v.ReplaceEnforcement([]byte(wire), s, now)
		if (err == nil) != tc.valid {
			t.Fatal("inconsistent table observation", tc, err)
		}
		if tc.valid {
			checkForwardLine(t, v, now.Add(29*time.Second), "NFT in "+tc.input+" | ingress matched | forward "+tc.forward+" | rules "+tc.declared+" | 29s")
		}
	}
}

func TestDeclaredFirewallDetailKeepsSelectionAndDropsExpiredLayers(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	raw := declaredExample(t)
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
		v, grant := declaredSelection(t, now, raw)
		if err := v.ReplaceEnforcement(raw, grant, now); err != nil {
			t.Fatal(err)
		}
		render := func(at time.Time) string {
			t.Helper()
			text := v.Render(size[0], size[1], at)
			lines := strings.Split(text, "\n")
			if len(lines) > size[1] {
				t.Fatal("too many lines")
			}
			for _, line := range lines {
				if len(line) > size[0] {
					t.Fatal("clipped", line)
				}
			}
			return text
		}
		v.Key("enter")
		prior := render(now)
		if !strings.Contains(prior, "n Firewall") {
			t.Fatal("missing shortcut")
		}
		v.Key("n")
		v.Key("j")
		got := render(now)
		for _, label := range []string{"Firewall structure", "Input and ingress: matched", "Forwarding        mismatch", "Declared rules    matched",
			"Compare mismatched layers", "Current enforcement: unverified", "Esc Back", "READ ONLY"} {
			if !strings.Contains(got, label) {
				t.Fatal(label, got)
			}
		}
		v.Key("esc")
		if render(now) != prior {
			t.Fatal("lost prior detail")
		}
		v.Key("n")
		late := render(now.Add(30 * time.Second))
		if !strings.Contains(late, "Observation: stale") || strings.Contains(late, "matched") || strings.Contains(late, "mismatch") {
			t.Fatal("late observation", late)
		}
		v.Key("p")
		paused := render(now.Add(30 * time.Second))
		if !v.Paused() || strings.Contains(paused, "n Firewall") || strings.Contains(paused, "Next checks") {
			t.Fatal(paused)
		}
		v.Invalidate()
		if got := render(now.Add(31 * time.Second)); strings.Contains(got, "Node:") || strings.Contains(got, "Firewall") {
			t.Fatal("private detail survived denial")
		}
	}
	missing := strings.NewReplacer("matched", "missing", "mismatch", "missing").Replace(string(raw))
	v, g := declaredSelection(t, now, []byte(missing))
	if err := v.ReplaceEnforcement([]byte(missing), g, now); err != nil {
		t.Fatal(err)
	}
	v.Key("n")
	got := v.Render(80, 24, now)
	if !strings.Contains(got, "share the missing table") || !strings.Contains(got, "Check the ingress table") {
		t.Fatal(got)
	}
	g.IncludeDeclared = false
	if err := v.ReplaceEnforcement([]byte(missing), g, now); err != ErrFrame || strings.Contains(v.Render(80, 24, now), "missing table") {
		t.Fatal("lost grant retained a detail")
	}
}
