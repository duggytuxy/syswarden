//go:build linux

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestTopologyAuditAndAlertAgreement(t *testing.T) {
	raw, err := os.ReadFile("../../../../testdata/contracts/v5-enforcement.json")
	var cases []struct {
		Wire   string
		Now    int64 `json:"now_unix_ms"`
		Status string
	}
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) != 15 {
		t.Fatal("shared observation vectors", err)
	}
	for _, test := range cases {
		var want topologyReceipt
		if err := json.Unmarshal([]byte(test.Wire), &want); err != nil {
			t.Fatal(err)
		}
		read := func(ctx context.Context) (uint32, string, string, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 3*time.Second {
				t.Fatal("unbounded read")
			}
			return want.Generation, want.Input, want.Ingress, nil
		}
		sample := observeTopology(t.Context(), read, func() time.Time { return time.UnixMilli(want.CapturedUnixMS) })
		now := time.UnixMilli(test.Now)
		var buf bytes.Buffer
		writeTopologyAudit(&buf, sample, now)
		if sample.status(now) != test.Status || !strings.HasSuffix(buf.String(), "SYSWARDEN_TOPOLOGY "+test.Wire+"\n") {
			t.Fatal("audit differs from the shared receipt")
		}
		panel := &topologyPanel{text: tview.NewTextView(), sample: sample}
		panel.render(now)
		status := panel.text.GetText(false)
		if !strings.HasPrefix(buf.String(), status+"\n") || !strings.Contains(status, "NFT STRUCTURE: "+test.Status) {
			t.Fatalf("inconsistent status %q", status)
		}
		if (test.Status == "unknown" || test.Status == "stale") && strings.Contains(status, "matched") {
			t.Fatal("exposed historical layer as current")
		}
	}
}

func TestTopologyInvalidatesRatherThanReplaying(t *testing.T) {
	base := time.UnixMilli(1800000000000)
	read := func(ctx context.Context) (uint32, string, string, error) { return 9, "matched", "matched", nil }
	panel := &topologyPanel{text: tview.NewTextView()}
	panel.sample = observeTopology(t.Context(), read, func() time.Time { return base })
	panel.render(base)
	first := panel.last
	if !strings.Contains(first, "matched") {
		t.Fatal("missing initial read")
	}
	panel.render(base.Add(topologyAge))
	if !strings.Contains(panel.last, "stale") {
		t.Fatal("old result survived")
	}
	panel.render(base.Add(time.Second))
	panel.render(base.Add(2 * time.Second))
	if !strings.Contains(panel.last, "unknown") {
		t.Fatal("clock rollback restored an old match")
	}
	for _, bad := range []topologyProbe{
		nil,
		func(context.Context) (uint32, string, string, error) {
			return 42, "matched", "matched", errors.New("private output")
		},
		func(context.Context) (uint32, string, string, error) { return 0, "matched", "matched", nil },
		func(context.Context) (uint32, string, string, error) { return 3, "matched", "private output", nil },
	} {
		panel.sample = observeTopology(t.Context(), bad, func() time.Time { return base })
		panel.render(base.Add(4 * time.Second))
		var b bytes.Buffer
		writeTopologyAudit(&b, panel.sample, base)
		if !strings.Contains(panel.last, "unknown") || strings.Contains(b.String(), "private") || strings.Contains(b.String(), "matched") || panel.sample.Generation != 0 {
			t.Fatal("failed observation exposed old, partial or untrusted data")
		}
	}
	reads := 0
	late := observeTopology(t.Context(), read, func() time.Time { reads++; return base.Add(time.Duration(reads-1) * topologyTimeout) })
	if late.Generation != 0 {
		t.Fatal("accepted late reply")
	}
}

func TestTopologyDuringPausedAlertsAndShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	screen := &alertReviewScreen{tcell.NewSimulationScreen("UTF-8"), make(chan string, 16)}
	app := tview.NewApplication().SetScreen(screen)
	screen.SetSize(80, 24)
	allow := make(chan struct{})
	probe := func(ctx context.Context) (uint32, string, string, error) {
		select {
		case <-allow:
			return 55, "matched", "missing", nil
		case <-ctx.Done():
			return 0, "", "", ctx.Err()
		}
	}
	kernel := func(ctx context.Context, q *alertUIQueue, v *alertReview, _ *tview.TextView) {
		q.enqueue(true, func() { v.receive(terminalAlert{received: time.Now(), source: "KERNEL", code: "OBSERVATION"}) })
		<-ctx.Done()
	}
	silent := func(ctx context.Context, _ *alertUIQueue, _ *alertReview, _ *tview.TextView) { <-ctx.Done() }
	done := make(chan error, 1)
	go func() { done <- runAlertsScreen(ctx, app, kernel, silent, probe) }()
	wait := func(label string) string {
		t.Helper()
		timer := time.NewTimer(4 * time.Second)
		defer timer.Stop()
		for {
			select {
			case frame := <-screen.frames:
				if strings.Contains(frame, label) {
					return frame
				}
			case <-timer.C:
				t.Fatal("missing frame", label)
			}
		}
	}
	wait("Rows 1")
	app.QueueEvent(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	wait("Session row 1")
	close(allow)
	frame := wait("NFT STRUCTURE: degraded")
	for _, text := range []string{"Session row 1", "PAUSED", "input matched, ingress missing", "Pending 0/128", "unverified"} {
		if !strings.Contains(frame, text) {
			t.Fatal("paused display lost", text)
		}
	}
	app.QueueEvent(tcell.NewEventKey(tcell.KeyCtrlC, 0, tcell.ModNone))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("exit blocked on next poll")
	}
}

func TestTopologyCancelsActiveProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, done := make(chan struct{}), make(chan struct{})
	q := newAlertUIQueue(ctx, tview.NewApplication())
	go func() {
		defer close(done)
		newTopologyPanel().follow(ctx, q, func(ctx context.Context) (uint32, string, string, error) {
			close(started)
			<-ctx.Done()
			return 0, "", "", ctx.Err()
		})
	}()
	<-started
	cancel()
	select {
	case <-done:
		if len(q.updates) != 0 {
			t.Fatal("late update after cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active read survived cancellation")
	}
}
