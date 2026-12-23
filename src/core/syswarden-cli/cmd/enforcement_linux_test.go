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
	"testing/synctest"
	"time"

	"syswarden-cli/pkg/firewall"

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
		read := func(ctx context.Context) (firewall.FirewallStructure, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 3*time.Second {
				t.Fatal("unbounded read")
			}
			return firewall.FirewallStructure{Generation: want.Generation, Input: want.Input, Ingress: want.Ingress, Forward: "missing"}, nil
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
	read := func(ctx context.Context) (firewall.FirewallStructure, error) {
		return firewall.FirewallStructure{Generation: 9, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
	}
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
		func(context.Context) (firewall.FirewallStructure, error) {
			return firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "matched", Forward: "matched"}, errors.New("private output")
		},
		func(context.Context) (firewall.FirewallStructure, error) {
			return firewall.FirewallStructure{Generation: 0, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
		},
		func(context.Context) (firewall.FirewallStructure, error) {
			return firewall.FirewallStructure{Generation: 3, Input: "matched", Ingress: "private output", Forward: "matched"}, nil
		},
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
	probe := func(ctx context.Context) (firewall.FirewallStructure, error) {
		select {
		case <-allow:
			return firewall.FirewallStructure{Generation: 55, Input: "matched", Ingress: "missing", Forward: "matched"}, nil
		case <-ctx.Done():
			return firewall.FirewallStructure{}, ctx.Err()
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
	for _, text := range []string{"Session row 1", "PAUSED", "input matched, ingress missing", "NFT FORWARD: matched", "Pending 0/128", "unverified"} {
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
		newTopologyPanel().follow(ctx, q, func(ctx context.Context) (firewall.FirewallStructure, error) {
			close(started)
			<-ctx.Done()
			return firewall.FirewallStructure{}, ctx.Err()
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

// Apply a whole pending batch before drawing, as the alert UI queue does.
func drawTopologyBatch(t *testing.T, queue *alertUIQueue, p *topologyPanel, width int) string {
	t.Helper()
	synctest.Wait()
	for len(queue.updates) != 0 {
		update := <-queue.updates
		if !update.redraw {
			t.Fatal("status update did not request a redraw")
		}
		update.apply()
	}
	p.render(time.Now())
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(width, 1)
	p.text.SetRect(1, 0, width-2, 1)
	p.text.Draw(screen)
	frame := strings.TrimSpace(alertScreenText(screen))
	if frame != p.last {
		t.Fatalf("%d-column display clipped %q to %q", width, p.last, frame)
	}
	return frame
}

func TestTopologyCoalescedTransitionsAndResize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		q := newAlertUIQueue(ctx, tview.NewApplication())
		p := newTopologyPanel()
		var calls uint32
		probe := func(context.Context) (firewall.FirewallStructure, error) {
			calls++
			if calls == 2 {
				return firewall.FirewallStructure{}, errors.New("private output")
			}
			return firewall.FirewallStructure{Generation: calls, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
		}
		go p.watch(ctx, q, probe, nil)
		if got := drawTopologyBatch(t, q, p, 80); !strings.Contains(got, "#0 | input matched, ingress matched") {
			t.Fatal("initial check counted as a change", got)
		}
		// In the fake clock, two polls can complete before the next frame.
		time.Sleep(2 * topologyPoll)
		for _, width := range []int{60, 80} {
			got := drawTopologyBatch(t, q, p, width)
			want := "NFT STRUCTURE: matched " + time.Now().UTC().Format("15:04:05Z") + " #2 was unknown"
			if !strings.HasPrefix(got, want) || strings.Contains(got, "private") {
				t.Fatal("lost failure and recovery in one frame", got)
			}
		}
		time.Sleep(topologyPoll)
		got := drawTopologyBatch(t, q, p, 60)
		if !strings.Contains(got, time.Now().UTC().Format("15:04:05Z")+" #2 was unknown") {
			t.Fatal("repeat failed to update time or changed the count", got)
		}
	})
}

func TestTopologyIdleTimeoutAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		q := newAlertUIQueue(ctx, tview.NewApplication())
		p := newTopologyPanel()
		release := make(chan struct{})
		var calls int
		probe := func(context.Context) (firewall.FirewallStructure, error) {
			calls++
			if calls == 2 {
				// Simulate a reader delayed beyond its own deadline.
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return firewall.FirewallStructure{Generation: 5, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
		}
		go p.follow(ctx, q, probe)
		if got := drawTopologyBatch(t, q, p, 80); !strings.Contains(got, "matched") {
			t.Fatal("initial match unavailable", got)
		}
		time.Sleep(topologyPoll + topologyTimeout)
		if got := drawTopologyBatch(t, q, p, 60); !strings.Contains(got, "unknown") || strings.Contains(got, "matched") {
			t.Fatal("blocked check retained previous layers", got)
		}
		time.Sleep(topologyAge - topologyTimeout - time.Millisecond)
		if got := drawTopologyBatch(t, q, p, 80); !strings.Contains(got, "unknown") {
			t.Fatal("early expiry", got)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(q.updates) == 0 || calls != 2 {
			t.Fatal("idle expiry required an event or another probe")
		}
		if got := drawTopologyBatch(t, q, p, 60); !strings.Contains(got, "stale") || strings.Contains(got, "matched") {
			t.Fatal("idle expiry failed", got)
		}
		close(release)
		if got := drawTopologyBatch(t, q, p, 80); !strings.Contains(got, "stale") {
			t.Fatal("late result restored a match", got)
		}
		time.Sleep(topologyPoll)
		if got := drawTopologyBatch(t, q, p, 60); !strings.Contains(got, "#3 was stale") || calls != 3 {
			t.Fatal("new check did not recover", got)
		}
	})
}

func TestTopologyTransitionLimitAndClockInvalidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTopologyPanel()
		q := newAlertUIQueue(t.Context(), tview.NewApplication())
		p.sample = topologyReceipt{Generation: 1, CapturedUnixMS: time.Now().UnixMilli(), Input: "matched", Ingress: "missing"}
		p.render(time.Now())
		for range 1001 {
			p.sample.Input, p.sample.Ingress = p.sample.Ingress, p.sample.Input
			p.render(time.Now())
		}
		for _, width := range []int{60, 80, 60} {
			if got := drawTopologyBatch(t, q, p, width); !strings.Contains(got, "#999+ layers changed") {
				t.Fatal("layer-only change or count limit lost", got)
			}
		}
		p.render(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))
		if got := drawTopologyBatch(t, q, p, 60); got != "NFT STRUCTURE: unknown --:--:--Z #999+ Blocking unverified" {
			t.Fatal("invalid clock exposed a past check", got)
		}
	})
}

func TestTopologyRequiresCoherentWallClock(t *testing.T) {
	read := func(context.Context) (firewall.FirewallStructure, error) {
		return firewall.FirewallStructure{Generation: 1, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
	}
	if got := observeTopology(t.Context(), read, nil); got != (topologyReceipt{}) {
		t.Fatal("missing clock supplied a receipt")
	}
	var buf bytes.Buffer
	writeFirewallAudit(t.Context(), &buf, read, nil)
	if strings.Count(buf.String(), "unknown") != 2 || strings.Contains(buf.String(), "TOPOLOGY ") {
		t.Fatal("missing clock produced a receipt or obscured a gap", buf.String())
	}
	start := time.Unix(12345, 600)
	for _, test := range []struct {
		start, end time.Time
		want       string
	}{
		{start, start.Add(-time.Nanosecond), "unknown"},
		{start, start.Add(topologyTimeout), "unknown"},
		{start, start.Add(topologyTimeout - time.Nanosecond), "matched"},
		{time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), "unknown"},
	} {
		n := 0
		got := observeTopology(t.Context(), read, func() time.Time {
			n++
			if n == 1 {
				return test.start
			}
			return test.end
		})
		if state := got.status(test.end); state != test.want || got.forwardStatus(state) != test.want ||
			test.want == "unknown" && got.Generation != 0 {
			t.Fatalf("inconsistent local or forward result for %v: %+v", test, got)
		}
	}
}

func TestTopologyClockRollbackAfterRead(t *testing.T) {
	base := time.Unix(1800000000, 0)
	end := base.Add(800 * time.Microsecond)
	draw := end.Add(-time.Nanosecond)
	read := func(context.Context) (firewall.FirewallStructure, error) {
		return firewall.FirewallStructure{Generation: 7, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
	}
	ticks := []time.Time{base, end, draw}
	clock := func() time.Time {
		now := ticks[0]
		ticks = ticks[1:]
		return now
	}
	var audit bytes.Buffer
	writeFirewallAudit(t.Context(), &audit, read, clock)
	if !strings.HasPrefix(audit.String(), "NFT STRUCTURE: unknown") ||
		!strings.Contains(audit.String(), "NFT FORWARD (docker_protect): unknown") ||
		strings.Count(audit.String(), `"generation":7`) != 2 {
		t.Fatal("audit changed historical bytes or projected a clock conflict as current")
	}
	ticks = []time.Time{base, end}
	r := observeTopology(t.Context(), read, clock)
	if r.status(end) != "matched" {
		t.Fatal("valid result lost at completion")
	}
	for _, checked := range []time.Time{draw, end} {
		p := newTopologyPanel()
		p.deliver(r, base, checked)
		p.render(draw)
		p.render(end)
		if p.state != "unknown" || p.forwardState != "unknown" || p.sample.CapturedUnixMS != 0 {
			t.Fatal("a rolled-back delivery or draw restored a prior observation")
		}
	}
	p := newTopologyPanel()
	p.deliver(r, base, end)
	p.render(end.Add(2 * time.Microsecond))
	p.render(end.Add(time.Microsecond))
	if p.state != "unknown" || p.forwardState != "unknown" {
		t.Fatal("a sub-millisecond rollback between draws kept a match")
	}
}

func TestTopologyDeliveryAccountsForOvertakenExpiry(t *testing.T) {
	base := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name         string
		age, elapsed time.Duration
		changes      int
	}{
		{"fresh", topologyAge - time.Millisecond, topologyAge - time.Millisecond, 0},
		{"exact boundary", topologyAge, topologyAge, 2},
		{"suspend", time.Hour, time.Second, 2},
		{"stalled wall clock", time.Second, topologyAge, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTopologyPanel()
			r := topologyReceipt{CapturedUnixMS: base.UnixMilli(), Generation: 10, Input: "matched", Ingress: "matched", forward: "missing"}
			p.deliver(r, base.Add(tc.age-tc.elapsed), base)
			now := base.Add(tc.age)
			r.CapturedUnixMS = now.UnixMilli()
			r.Generation++
			p.deliver(r, now, now)
			p.render(now)
			if p.changes != tc.changes || p.forwardChanges != tc.changes || p.state != "matched" || p.forwardState != "missing" {
				t.Fatal("incorrect expiry history", p.changes, p.forwardChanges)
			}
			if tc.changes > 0 && (p.change != "was stale" || p.forwardChange != "was stale") {
				t.Fatal("lost gap")
			}
		})
	}
}

func TestTopologyDeliveryKeepsIndependentTransitions(t *testing.T) {
	p := newTopologyPanel()
	base := time.Unix(1800000000, 0)
	r := topologyReceipt{CapturedUnixMS: base.UnixMilli(), Generation: 10, Input: "matched", Ingress: "matched", forward: "mismatch"}
	p.deliver(r, base, base)
	now := base.Add(topologyAge)
	p.render(now)
	r.CapturedUnixMS = now.UnixMilli()
	r.forward = "matched"
	p.deliver(r, now, now)
	p.render(now)
	if p.changes != 2 || p.forwardChanges != 2 {
		t.Fatal("expiry counted twice")
	}
	r.CapturedUnixMS++
	r.forward = "missing"
	now = now.Add(time.Millisecond)
	p.deliver(r, now, now)
	if p.changes != 2 || p.forwardChanges != 3 {
		t.Fatal("forwarding changed local history")
	}
	r.CapturedUnixMS = base.UnixMilli()
	p.deliver(r, base, base)
	if p.state != "unknown" || p.forwardState != "unknown" || p.sample.CapturedUnixMS != 0 {
		t.Fatal("rollback retained a match")
	}
}

func TestTopologyLaunchClockOrdering(t *testing.T) {
	start := time.Unix(1800000000, 800000)
	end := start.Add(100 * time.Microsecond)
	read := func(context.Context) (firewall.FirewallStructure, error) {
		return firewall.FirewallStructure{Generation: 7, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
	}
	for _, tc := range []struct {
		previous, began time.Time
		valid           bool
	}{
		{start, start, true},
		{start.Add(-time.Nanosecond), start.Add(time.Nanosecond), true},
		{start.Add(time.Nanosecond), start, false},
		{start, start.Add(-time.Nanosecond), false},
	} {
		ticks := []time.Time{tc.began, end}
		r := observeTopology(t.Context(), read, func() time.Time { v := ticks[0]; ticks = ticks[1:]; return v })
		if r.status(end) != "matched" || r.orderedLaunch(tc.previous, start) != tc.valid {
			t.Fatal("incorrect launch ordering", tc)
		}
	}
}
