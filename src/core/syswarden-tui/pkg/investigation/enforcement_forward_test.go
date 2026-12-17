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

const forwardWire = `{"schema":"syswarden.enforcement.v2","scope":"nft-input-ingress-forward","captured_unix_ms":1800000000000,"generation":42,"input":"matched","ingress":"matched","forward":"matched"}`

func forwardExample(t *testing.T, wire string, now time.Time, earliest int64) (*EnforcementView, EnforcementSelection) {
	t.Helper()
	f := example(t)
	f.At = now.Unix()
	r := &f.Rows[0]
	r.Collected, r.Until = f.At, f.At+60
	r.Incident, r.Action, r.Attempt = "incident", "action", "attempt"
	r.History, r.Head = "verified", strings.Repeat("b", 64)
	s := EnforcementSelection{
		Scope: f.Scope, Revision: f.Revision, Cluster: r.Cluster, Node: r.Node, Epoch: r.Epoch,
		EarliestUnixMS: earliest, IncludeForward: true, Digest: sha256.Sum256([]byte(wire)),
	}
	var v EnforcementView
	replacePeers(t, &v, f, now)
	if err := v.ReplaceEnforcement([]byte(wire), s, now); err != nil {
		t.Fatal(err)
	}
	return &v, s
}

func checkForwardLine(t *testing.T, v *EnforcementView, now time.Time, want string) {
	t.Helper()
	for _, size := range [][2]int{{80, 24}, {120, 40}} {
		width, height := size[0], size[1]
		screen := v.Render(width, height, now)
		lines := strings.Split(screen, "\n")
		if len(lines) < 2 || len(lines) > height || len(lines[1]) > width || lines[1] != want {
			t.Fatalf("want %q at %dx%d, got %q", want, width, height, screen)
		}
		lines[1] = ""
		if strings.Join(lines, "\n") != v.view.Render(width, height, now) {
			t.Fatal("observation changed the investigation outside the blank header line")
		}
	}
}

func TestForwardSharedContract(t *testing.T) {
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-enforcement-forward.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Wire     string `json:"wire"`
		Now      int64  `json:"now_unix_ms"`
		Earliest int64  `json:"earliest_unix_ms"`
		Status   string `json:"status"`
		Forward  string `json:"forward"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors) < 10 {
		t.Fatal("missing forward observation vectors", err)
	}
	for i, vector := range vectors {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			now := time.UnixMilli(vector.Now)
			v, s := forwardExample(t, vector.Wire, now, vector.Earliest)
			var r enforcementReceipt
			if err := json.Unmarshal([]byte(vector.Wire), &r); err != nil {
				t.Fatal(err)
			}
			want := "NFT local: " + vector.Status + " | forward " + vector.Forward
			if vector.Status != "unknown" && vector.Status != "stale" {
				age := (vector.Now - min(vector.Earliest, r.Captured)) / 1000
				want = fmt.Sprintf("NFT local: %s | input %s, ingress %s | forward %s | %ds",
					vector.Status, r.Input, r.Ingress, vector.Forward, age)
			}
			checkForwardLine(t, v, now, want)
			v.Key("enter")
			checkForwardLine(t, v, now, want)
			if vector.Now < r.Captured {
				later := time.UnixMilli(r.Captured)
				checkForwardLine(t, v, later, want)
				if err := deliverObservation(v, s, vector.Wire, later); err != nil {
					t.Fatal(err)
				}
				checkForwardLine(t, v, later, want)
				v.Key("p")
				checkForwardLine(t, v, later, want)
			}
		})
	}
}

func TestForwardAuthorization(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, name := range []string{"without opt-in", "downgrade", "digest", "node", "bound", "v1 conflict", "forward conflict", "denial during pause"} {
		t.Run(name, func(t *testing.T) {
			v, s := forwardExample(t, forwardWire, now, now.UnixMilli())
			data := []byte(forwardWire)
			switch name {
			case "without opt-in":
				s.IncludeForward = false
			case "downgrade":
				// Use a newer capture so ordering alone cannot reject v1.
				data = []byte(strings.Replace(matchedWire, "1800000000000", "1800000000001", 1))
				s.Digest = sha256.Sum256(data)
			case "digest":
				s.Digest[0] ^= 1
			case "node":
				s.Node = "other"
			case "bound":
				s.EarliestUnixMS = 0
			case "v1 conflict":
				s.IncludeForward = false
				data = []byte(matchedWire)
				s.Digest = sha256.Sum256(data)
			case "forward conflict":
				data = []byte(strings.Replace(forwardWire, `"forward":"matched"`, `"forward":"missing"`, 1))
				s.Digest = sha256.Sum256(data)
			case "denial during pause":
				v.Key("p")
				data = nil
			}
			later := now.Add(time.Millisecond)
			if v.ReplaceEnforcement(data, s, later) == nil || v.receipt != (enforcementReceipt{}) ||
				!strings.Contains(v.Render(80, 24, later), "Snapshot unavailable") {
				t.Fatal("invalid receipt or authorization retained the selection")
			}
		})
	}
}

func TestForwardMalformedReceipt(t *testing.T) {
	replace := func(old, next string) string { return strings.Replace(forwardWire, old, next, 1) }
	const field = `"forward":"matched"`
	for name, wire := range map[string]string{
		"missing field":                    replace(","+field, ""),
		"duplicate":                        replace(field, field+","+field),
		"unknown field":                    replace(field, field+`,"other":true`),
		"wrong order":                      replace(`"ingress":"matched",`+field, field+`,"ingress":"matched"`),
		"alias":                            replace(field, `"Forward":"matched"`),
		"escaped":                          replace(field, `"forward":"match\u0065d"`),
		"null":                             replace(field, `"forward":null`),
		"empty":                            replace(field, `"forward":""`),
		"unexpected":                       replace(field, `"forward":"stale"`),
		"wrong scope":                      replace("-forward", ""),
		"wrong schema":                     replace("v2", "v1"),
		"v1 with forward":                  strings.Replace(matchedWire, "}", ","+field+"}", 1),
		"unknown input":                    replace("matched", "unknown"),
		"absent table":                     replace("matched", "missing"),
		"unknown forward without table":    strings.Replace(replace("matched", "missing"), field, `"forward":"unknown"`, 1),
		"known forward without generation": strings.Replace(replace("42", "0"), "matched", "unknown", 2),
		"trailing":                         forwardWire + "\n",
		"oversized":                        forwardWire + strings.Repeat(" ", 513),
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte(wire)
			if r, err := decodeEnforcement(data, sha256.Sum256(data)); err == nil || r != (enforcementReceipt{}) {
				t.Fatal("malformed observation accepted or disclosed")
			}
		})
	}
}

func TestForwardPauseExpiryAndOrdering(t *testing.T) {
	now := time.Unix(1800000000, 0)
	v, s := forwardExample(t, forwardWire, now, now.UnixMilli())
	v.Key("p")
	later := now.Add(time.Second)
	newer := strings.Replace(forwardWire, "1800000000000", "1800000001000", 1)
	s.EarliestUnixMS = later.UnixMilli()
	if err := deliverObservation(v, s, newer, later); err != nil {
		t.Fatal(err)
	}
	checkForwardLine(t, v, later, "NFT local: unknown | forward unknown")
	expiry := now.Add(30 * time.Second)
	checkForwardLine(t, v, expiry, "NFT local: stale | forward stale")
	v.Key("p")
	checkStructure(t, v, expiry, "unknown")
	if deliverObservation(v, s, forwardWire, expiry) == nil || !strings.Contains(v.Render(80, 24, expiry), "Snapshot unavailable") {
		t.Fatal("pause lost capture ordering")
	}
}

func TestForwardClockRollback(t *testing.T) {
	now := time.Unix(1800000000, 0)
	v, _ := forwardExample(t, forwardWire, now, now.UnixMilli())
	v.Render(20, 10, now.Add(time.Millisecond))
	if !strings.Contains(v.Render(80, 24, now), "Snapshot unavailable") || v.receipt != (enforcementReceipt{}) {
		t.Fatal("clock rollback during resize retained a forward observation")
	}
}
