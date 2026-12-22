//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"syswarden-cli/pkg/firewall"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const (
	topologyPoll    = 15 * time.Second
	topologyTimeout = 3 * time.Second
	topologyAge     = 30 * time.Second
)

type topologyProbe func(context.Context) (firewall.FirewallStructure, error)

// Keep this local producer compatible with Core's native topology contract.
// It grants no authority to block, repair or attribute a particular event.
type topologyReceipt struct {
	Schema         string `json:"schema"`
	Scope          string `json:"scope"`
	CapturedUnixMS int64  `json:"captured_unix_ms"`
	Generation     uint32 `json:"generation"`
	Input          string `json:"input"`
	Ingress        string `json:"ingress"`
	forward        string // Private to the sample. Only the v2 encoder includes this field.
}

func topologyLayer(s string) bool { return s == "matched" || s == "missing" || s == "mismatch" }

func unknownTopology(started time.Time) topologyReceipt {
	r := topologyReceipt{Schema: "syswarden.enforcement.v1", Scope: "nft-input-ingress", CapturedUnixMS: started.UnixMilli(), Input: "unknown", Ingress: "unknown", forward: "unknown"}
	if started.UTC().Year() < 1970 || started.UTC().Year() > 9999 || r.CapturedUnixMS < 1 {
		return topologyReceipt{}
	}
	return r
}

func observeTopology(parent context.Context, read topologyProbe, now func() time.Time) topologyReceipt {
	// Charge acquisition time to the freshness budget. A failed refresh
	// immediately replaces previous matches with an explicit unknown.
	if now == nil {
		return topologyReceipt{}
	}
	started := now()
	r := unknownTopology(started)
	if r.CapturedUnixMS == 0 || read == nil || parent == nil || parent.Err() != nil {
		return r
	}
	ctx, cancel := context.WithTimeout(parent, topologyTimeout)
	defer cancel()
	// The caller can set a shorter deadline than the display budget. Check
	// the actual deadline separately from the injected receipt clock.
	deadline, bounded := ctx.Deadline()
	expired := func() bool { return !bounded || parent.Err() != nil || ctx.Err() != nil || time.Until(deadline) <= 0 }
	if expired() {
		return r
	}
	sample, err := read(ctx)
	end := now()
	if err != nil || sample.Generation == 0 || !topologyLayer(sample.Input) || !topologyLayer(sample.Ingress) ||
		(sample.Input == "missing" && sample.Forward != "missing") ||
		expired() || !withinProbeBudget(started, end) {
		return r
	}
	r.Generation, r.Input, r.Ingress = sample.Generation, sample.Input, sample.Ingress
	if topologyLayer(sample.Forward) {
		r.forward = sample.Forward
	}
	return r
}

// A monotonic reading can stay in budget over a wall-clock correction or
// suspend. The exported receipts use wall time, so require both intervals.
func withinProbeBudget(start, end time.Time) bool {
	elapsed := end.Sub(start)
	wall := end.UTC().Sub(start.UTC())
	return end.UTC().Year() <= 9999 && wall >= 0 && wall < topologyTimeout &&
		elapsed >= 0 && elapsed < topologyTimeout
}

func (r topologyReceipt) status(now time.Time) string {
	switch {
	case now.UTC().Year() < 1970 || now.UTC().Year() > 9999 || r.CapturedUnixMS < 1 || now.UnixMilli() < r.CapturedUnixMS:
		return "unknown"
	case now.UnixMilli()-r.CapturedUnixMS >= topologyAge.Milliseconds():
		return "stale"
	case r.Generation == 0 || !topologyLayer(r.Input) || !topologyLayer(r.Ingress):
		return "unknown"
	case r.Input == "matched" && r.Ingress == "matched":
		return "matched"
	case r.Input == "missing" && r.Ingress == "missing":
		return "unavailable"
	default:
		return "degraded"
	}
}

// Both paths share the acquisition deadline. A local match alone cannot
// establish anything about the contents of the forward chain.
func (r topologyReceipt) forwardStatus(local string) string {
	if local == "stale" || local == "unknown" {
		return local
	}
	if !topologyLayer(r.forward) {
		return "unknown"
	}
	return r.forward
}

// Keep the original receipt byte for byte. The extended receipt binds all
// three results to the same generation and start time, never to the draw time.
func (r topologyReceipt) writeForwardReceipt(w io.Writer) {
	if r.CapturedUnixMS == 0 {
		return
	}
	r.Schema, r.Scope = "syswarden.enforcement.v2", "nft-input-ingress-forward"
	doc := struct {
		topologyReceipt
		Forward string `json:"forward"`
	}{r, r.forward}
	if data, err := json.Marshal(doc); err == nil {
		fmt.Fprintf(w, "SYSWARDEN_FORWARD_TOPOLOGY %s\n", data)
	}
}

func (r topologyReceipt) line(now time.Time) string {
	return r.summary(r.status(now))
}

func (r topologyReceipt) summary(state string) string {
	if state == "unknown" || state == "stale" {
		return "NFT STRUCTURE: " + state + " | Blocking unverified"
	}
	return fmt.Sprintf("NFT STRUCTURE: %s | input %s, ingress %s", state, r.Input, r.Ingress)
}

func writeTopologyAudit(w io.Writer, r topologyReceipt, now time.Time) {
	fmt.Fprintln(w, r.line(now))
	fmt.Fprintln(w, "Dynamic IPv4/IPv6 ban structure only. Packet delivery and individual bans remain unverified.")
	if r.CapturedUnixMS > 0 {
		if data, err := json.Marshal(r); err == nil {
			fmt.Fprintf(w, "SYSWARDEN_TOPOLOGY %s\n", data)
		}
	}
}

// Only the application loop reads and writes the visible state. Sampling
// continues in pause and details. It never advances an alert source clock
// or inserts repeated status messages as events. The bounded queue applies
// backpressure while a previous draw is busy.
type topologyPanel struct {
	sample   topologyReceipt
	started  time.Time
	text     *tview.TextView
	last     string
	lastRead int64
	width    int
	state    string
	summary  string
	changes  int
	change   string

	forwardText    *tview.TextView
	forwardState   string
	forwardChange  string
	forwardLast    string
	forwardChanges int
}

func newTopologyPanel() *topologyPanel {
	p := &topologyPanel{text: tview.NewTextView().SetWrap(false), forwardText: tview.NewTextView().SetWrap(false)}
	p.text.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if p.width != width {
			p.width = width
			p.updateText()
		}
		return x, y, width, height
	})
	p.updateText()
	return p
}

// Record each delivery even when the queue coalesces several into one draw.
// Neither a new generation nor a different check time is a state change.
func (p *topologyPanel) record(state string) {
	summary := p.sample.summary(state)
	if p.state != "" && p.summary != summary {
		p.changes = min(p.changes+1, 1000)
		p.change = "was " + p.state
		if p.state == state {
			p.change = "layers changed"
		}
	}
	p.state, p.summary = state, summary
	next := p.sample.forwardStatus(state)
	if p.forwardState != "" && next != p.forwardState {
		p.forwardChanges = min(p.forwardChanges+1, 1000)
		p.forwardChange = "was " + p.forwardState
	}
	p.forwardState = next
}

// A fresh reply can overtake an expiry notification after a stalled
// poll or suspend. Account for the previous deadline before replacing
// either path, using the acquisition clock rather than the next draw.
func (p *topologyPanel) deliver(r topologyReceipt, start, checked time.Time) {
	if p.sample.CapturedUnixMS > 0 {
		switch {
		case checked.UnixMilli() < p.sample.CapturedUnixMS || checked.UnixMilli() < p.lastRead:
			r, start = topologyReceipt{}, time.Time{}
		case p.sample.status(checked) == "stale" || (!p.started.IsZero() && checked.Sub(p.started) >= topologyAge):
			p.record("stale")
		}
	}
	p.sample, p.started = r, start
	p.record(r.status(checked))
}

func (p *topologyPanel) render(now time.Time) {
	hasSample := p.state != "" || p.sample.CapturedUnixMS > 0
	if now.UTC().Year() < 1970 || now.UTC().Year() > 9999 ||
		now.UnixMilli() < p.lastRead || p.sample.CapturedUnixMS > now.UnixMilli() {
		p.sample = topologyReceipt{}
		p.started = time.Time{}
	}
	p.lastRead = now.UnixMilli()
	if hasSample {
		state := p.sample.status(now)
		// A stalled wall clock must not extend the local freshness budget.
		if !p.started.IsZero() && now.Sub(p.started) >= topologyAge {
			state = "stale"
		}
		p.record(state)
	}
	p.updateText()
}

func (p *topologyPanel) updateText() {
	line := p.summary
	if p.state == "" {
		line = p.sample.summary("unknown")
	} else if p.width > 0 {
		line = p.displayLine()
	}
	if line != p.last {
		p.last = line
		p.text.SetText(line)
	}
	if p.forwardText != nil {
		if line := p.forwardLine(); line != p.forwardLast {
			p.forwardLast = line
			p.forwardText.SetText(line)
		}
	}
}

func (p *topologyPanel) stamp() string {
	if p.sample.CapturedUnixMS <= 0 {
		return "--:--:--Z"
	}
	return time.UnixMilli(p.sample.CapturedUnixMS).UTC().Format("15:04:05Z")
}

func topologyCount(n int) string {
	if n > 999 {
		return "#999+"
	}
	return fmt.Sprintf("#%d", n)
}

func (p *topologyPanel) forwardLine() string {
	if p.forwardState == "" {
		return "NFT FORWARD: unknown"
	}
	line := "NFT FORWARD: " + p.forwardState + " " + p.stamp() + " " + topologyCount(p.forwardChanges)
	if p.forwardState != "unknown" && p.forwardState != "stale" && p.forwardChange != "" {
		line += " " + p.forwardChange
	}
	return line
}

func (p *topologyPanel) displayLine() string {
	stamp, count := p.stamp(), topologyCount(p.changes)
	line := "NFT STRUCTURE: " + p.state + " " + stamp + " " + count
	if p.state == "unknown" || p.state == "stale" {
		return line + " Blocking unverified"
	}
	if p.change != "" {
		line += " " + p.change
	}
	full := " | input " + p.sample.Input + ", ingress " + p.sample.Ingress
	if len(line)+len(full) <= p.width {
		return line + full
	}
	if pair := " | " + p.sample.Input + "/" + p.sample.Ingress; len(line)+len(pair) <= p.width {
		return line + pair
	}
	return line
}

func (p *topologyPanel) follow(ctx context.Context, queue *alertUIQueue, read topologyProbe) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	p.watch(ctx, queue, read, ticker.C)
}

func (p *topologyPanel) watch(ctx context.Context, queue *alertUIQueue, read topologyProbe, ticks <-chan time.Time) {
	replies := make(chan topologyReceipt, 1)
	next := time.After(0)
	var deadline, expiry <-chan time.Time
	var started time.Time
	lastWall := time.Now().UnixMilli()
	var expiresMS int64
	for ctx.Err() == nil {
		var r topologyReceipt
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			// Only wake the UI on a clock discontinuity. A rollback also
			// invalidates an in-flight reply, even if the clock catches up.
			previous := lastWall
			lastWall = time.Now().UnixMilli()
			if lastWall >= previous {
				if expiry != nil && lastWall >= expiresMS {
					expiry = time.After(0)
				}
				continue
			}
			started = time.Time{}
		case <-expiry:
			expiry = nil
			if !queue.enqueue(true, func() { p.render(time.Now()) }) {
				return
			}
			continue
		case <-next:
			next = nil
			started = time.Now()
			deadline = time.After(topologyTimeout)
			go func() { replies <- observeTopology(ctx, read, time.Now) }()
			continue
		case <-deadline:
			r = unknownTopology(started)
		case r = <-replies:
			// Never overlap probes or accept a late reply, even if a reader
			// takes longer than its context deadline to return.
			next = time.After(topologyPoll)
			if deadline == nil {
				continue
			}
		}
		deadline, expiry = nil, nil
		start, checked := started, time.Now()
		if checked.UnixMilli() < lastWall || r.CapturedUnixMS > checked.UnixMilli() {
			r, start = topologyReceipt{}, time.Time{}
		} else if !withinProbeBudget(start, checked) {
			r = unknownTopology(start)
		}
		lastWall = checked.UnixMilli()
		if r.CapturedUnixMS > 0 {
			expiresMS = r.CapturedUnixMS + topologyAge.Milliseconds()
			expiry = time.After(topologyAge - checked.Sub(start))
		}
		if !queue.enqueue(true, func() {
			p.deliver(r, start, checked)
		}) {
			return
		}
	}
}
