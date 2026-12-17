//go:build linux

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"syswarden-cli/pkg/firewall"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestForwardSharedAuditAndAlerts(t *testing.T) {
	raw, err := os.ReadFile("../../../../testdata/contracts/v5-enforcement-forward.json")
	var cases []struct {
		Wire, Status, Forward string
		Now                   int64 `json:"now_unix_ms"`
		Earliest              int64 `json:"earliest_unix_ms"`
	}
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) != 15 {
		t.Fatal("missing shared observations", err)
	}
	for _, tc := range cases {
		var r struct {
			topologyReceipt
			Forward string `json:"forward"`
		}
		if err := json.Unmarshal([]byte(tc.Wire), &r); err != nil {
			t.Fatal(err)
		}
		start, now := time.UnixMilli(r.CapturedUnixMS), time.UnixMilli(tc.Now)
		reads, ticks := 0, 0
		probe := func(ctx context.Context) (firewall.FirewallStructure, error) {
			reads++
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded observation")
			}
			return firewall.FirewallStructure{Generation: r.Generation, Input: r.Input, Ingress: r.Ingress, Forward: r.Forward}, nil
		}
		var out bytes.Buffer
		writeFirewallAudit(t.Context(), &out, probe, func() time.Time {
			ticks++
			if ticks <= 2 {
				return start
			}
			return now
		})
		text := out.String()
		if reads != 1 || strings.Count(text, "SYSWARDEN_TOPOLOGY ") != 1 ||
			strings.Count(text, "SYSWARDEN_FORWARD_TOPOLOGY ") != 1 ||
			!strings.HasSuffix(text, "SYSWARDEN_FORWARD_TOPOLOGY "+tc.Wire+"\n") {
			t.Fatal("wire drift or a second kernel read")
		}
		p := newTopologyPanel()
		p.sample = observeTopology(t.Context(), probe, func() time.Time { return start })
		// Only a remote collector has a separate lower bound. Exercise the
		// equivalent local monotonic budget without changing the capture bytes.
		p.started = time.UnixMilli(tc.Earliest)
		p.render(now)
		if p.state != tc.Status || p.forwardState != tc.Forward ||
			!strings.HasPrefix(p.forwardText.GetText(false), "NFT FORWARD: "+tc.Forward+" ") {
			t.Fatal("alert and shared status disagree", tc.Status, tc.Forward, p.state, p.forwardState)
		}
		if tc.Earliest >= min(tc.Now, r.CapturedUnixMS) &&
			(!strings.Contains(text, "NFT STRUCTURE: "+tc.Status+" |") ||
				!strings.Contains(text, "NFT FORWARD (docker_protect): "+tc.Forward+"\n")) {
			t.Fatal("audit and alert disagree at the same local age")
		}
	}
}

func TestForwardRejectsConflictingAcquisition(t *testing.T) {
	for _, tc := range []struct {
		input, forward string
		failure        error
		generation     uint32
	}{
		{"missing", "matched", nil, 0},
		{"missing", "unknown", nil, 0},
		{"matched", "matched", errors.New("private output"), 0},
		{"matched", "private output", nil, 9},
	} {
		var buf bytes.Buffer
		writeFirewallAudit(t.Context(), &buf, func(context.Context) (firewall.FirewallStructure, error) {
			return firewall.FirewallStructure{Input: tc.input, Ingress: "matched", Forward: tc.forward, Generation: 9}, tc.failure
		}, time.Now)
		_, wire, ok := strings.Cut(buf.String(), "SYSWARDEN_FORWARD_TOPOLOGY ")
		var got struct {
			Generation uint32
			Forward    string
		}
		if !ok || json.Unmarshal([]byte(wire), &got) != nil || got.Generation != tc.generation ||
			got.Forward != "unknown" || strings.Contains(buf.String(), "private") || tc.generation == 0 && strings.Contains(buf.String(), "matched") {
			t.Fatal("inconsistent observation survived")
		}
	}
}

func TestForwardQuietTransitions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		panel := newTopologyPanel()
		q := newAlertUIQueue(ctx, tview.NewApplication())
		var calls atomic.Uint32
		release := make(chan struct{})
		// The sixth read outlives its own deadline. Only release or shutdown
		// ends it, so expiry must happen without an intervening refresh.
		probe := func(context.Context) (firewall.FirewallStructure, error) {
			call := calls.Add(1)
			state := "matched"
			switch call {
			case 2:
				state = "missing"
			case 3:
				state = "mismatch"
			case 6:
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return firewall.FirewallStructure{Generation: call, Input: "matched", Ingress: "matched", Forward: state}, nil
		}
		go panel.follow(ctx, q, probe)
		check := func(width int, local, forward, count string) {
			t.Helper()
			if line := drawTopologyBatch(t, q, panel, width); !strings.Contains(line, "NFT STRUCTURE: "+local+" ") {
				t.Fatal("wrong local state", line)
			}
			screen := tcell.NewSimulationScreen("UTF-8")
			if err := screen.Init(); err != nil {
				t.Fatal(err)
			}
			defer screen.Fini()
			screen.SetSize(width, 1)
			panel.forwardText.SetRect(1, 0, width-2, 1)
			panel.forwardText.Draw(screen)
			line := strings.TrimSpace(alertScreenText(screen))
			if line != panel.forwardLast || !strings.HasPrefix(line, "NFT FORWARD: "+forward+" ") || !strings.Contains(line, count) {
				t.Fatal("wrong or clipped forwarding state", line)
			}
		}
		check(80, "matched", "matched", "#0")
		// The screen can draw after more than one poll on a quiet stream.
		time.Sleep(2 * topologyPoll)
		check(60, "matched", "mismatch", "#2 was missing")
		time.Sleep(2 * topologyPoll)
		check(120, "matched", "matched", "#3 was mismatch")
		if panel.changes != 0 {
			t.Fatal("forwarding changes counted as local transitions")
		}
		time.Sleep(topologyPoll + topologyTimeout)
		check(60, "unknown", "unknown", "#4")
		if strings.Contains(panel.forwardLast, "matched") {
			t.Fatal("timeout retained obsolete detail")
		}
		time.Sleep(topologyAge - topologyTimeout)
		check(80, "stale", "stale", "#5")
		close(release)
		check(80, "stale", "stale", "#5")
		if calls.Load() != 6 {
			t.Fatal("overlapping or unexpected read")
		}
		time.Sleep(topologyPoll)
		check(80, "matched", "matched", "#6 was stale")
	})
}

func TestForwardClockAndChangeLimit(t *testing.T) {
	p := newTopologyPanel()
	now := time.Unix(1800000000, 0)
	p.sample = topologyReceipt{Generation: 7, CapturedUnixMS: now.UnixMilli(), Input: "matched", Ingress: "matched", forward: "matched"}
	p.render(now)
	for i := range 1001 {
		p.sample.forward = []string{"mismatch", "matched"}[i%2]
		p.render(now)
	}
	if p.changes != 0 || !strings.Contains(p.forwardLast, "#999+ was matched") {
		t.Fatal("wrong independent count", p.forwardLast)
	}
	p.render(now.Add(-time.Millisecond))
	p.render(now)
	if p.forwardState != "unknown" || strings.Contains(p.forwardLast, "matched") || p.sample.CapturedUnixMS != 0 {
		t.Fatal("clock rollback restored a previous match")
	}
}
