//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/rivo/tview"
)

const (
	topologyPoll    = 15 * time.Second
	topologyTimeout = 3 * time.Second
	topologyAge     = 30 * time.Second
)

type topologyProbe func(context.Context) (uint32, string, string, error)

// Keep this local producer compatible with Core's native topology contract.
// It grants no authority to block, repair or attribute a particular event.
type topologyReceipt struct {
	Schema         string `json:"schema"`
	Scope          string `json:"scope"`
	CapturedUnixMS int64  `json:"captured_unix_ms"`
	Generation     uint32 `json:"generation"`
	Input          string `json:"input"`
	Ingress        string `json:"ingress"`
}

func topologyLayer(s string) bool { return s == "matched" || s == "missing" || s == "mismatch" }

func observeTopology(parent context.Context, read topologyProbe, now func() time.Time) topologyReceipt {
	// Charge acquisition time to the freshness budget. A failed refresh
	// immediately replaces previous matches with an explicit unknown.
	started := now()
	r := topologyReceipt{Schema: "syswarden.enforcement.v1", Scope: "nft-input-ingress", CapturedUnixMS: started.UnixMilli(), Input: "unknown", Ingress: "unknown"}
	if started.UTC().Year() < 1970 || started.UTC().Year() > 9999 || r.CapturedUnixMS < 1 {
		return topologyReceipt{}
	}
	if read == nil || parent.Err() != nil {
		return r
	}
	ctx, cancel := context.WithTimeout(parent, topologyTimeout)
	defer cancel()
	generation, input, ingress, err := read(ctx)
	end := now()
	if err != nil || generation == 0 || !topologyLayer(input) || !topologyLayer(ingress) ||
		ctx.Err() != nil || end.UnixMilli() < r.CapturedUnixMS || end.Sub(started) >= topologyTimeout {
		return r
	}
	r.Generation, r.Input, r.Ingress = generation, input, ingress
	return r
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

func (r topologyReceipt) line(now time.Time) string {
	state := r.status(now)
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
	text     *tview.TextView
	last     string
	lastRead int64
}

func newTopologyPanel() *topologyPanel {
	p := &topologyPanel{text: tview.NewTextView().SetWrap(false)}
	p.render(time.Now())
	return p
}

func (p *topologyPanel) render(now time.Time) {
	if now.UnixMilli() < p.lastRead || p.sample.CapturedUnixMS > now.UnixMilli() {
		p.sample = topologyReceipt{}
	}
	p.lastRead = now.UnixMilli()
	line := p.sample.line(now)
	if line != p.last {
		p.last = line
		p.text.SetText(line)
	}
}

func (p *topologyPanel) follow(ctx context.Context, queue *alertUIQueue, read topologyProbe) {
	for {
		r := observeTopology(ctx, read, time.Now)
		if !queue.enqueue(true, func() { p.sample = r }) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(topologyPoll):
		}
	}
}
