package cloudflare

import (
	"io"
	"net/netip"
	"time"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
)

type matchKey struct {
	client netip.Addr
	at     time.Time
	ray    string
}

type matchGroup struct {
	positions          map[uint16]bool
	highest            uint16
	collision, blocked bool
}

func (g *matchGroup) contiguous() bool {
	return !g.collision && len(g.positions) == int(g.highest)+1
}

// Reconcile joins two bounded deliveries from the same approved site.
// Different sources and rules can contribute to one candidate group.
// A Ray ID alone is insufficient to join records.
func Reconcile(input io.Reader, scope config.CloudflareConfig) (v5.CloudflareChains, error) {
	first, next, err := readPair(input, scope)
	if err != nil {
		return v5.CloudflareChains{}, err
	}
	return reconcile(first, next)
}

// buildGroups deduplicates before assigning positions. Reevaluate the
// complete group after every export has been consumed. A later delivery
// can fill a gap or reveal a collision in a previously complete group.
func buildGroups(batches []Batch) (map[matchKey]*matchGroup, map[matchKey]bool, int, error) {
	groups := make(map[matchKey]*matchGroup)
	seen := make(map[event]string)
	pending := make(map[matchKey]bool)
	for i, b := range batches {
		for _, row := range b.rows {
			if prior, ok := seen[row.event]; ok {
				if prior != row.action {
					return nil, nil, 0, errInput
				}
				continue
			}
			seen[row.event] = row.action
			key := matchKey{row.client, row.at, row.ray}
			g := groups[key]
			if g == nil {
				g = &matchGroup{positions: make(map[uint16]bool)}
				groups[key] = g
			}
			// Never allocate an array proportional to an input index.
			if g.positions[row.index] {
				g.collision = true
			}
			g.positions[row.index] = true
			g.highest = max(g.highest, row.index)
			if row.index == 0 {
				g.blocked = row.action == "block"
			}
		}
		if i == 0 {
			for key, g := range groups {
				pending[key] = !g.contiguous()
			}
		}
	}
	return groups, pending, len(seen), nil
}

func reconcile(first, next Batch) (v5.CloudflareChains, error) {
	if first.scope != next.scope || len(first.rows) == 0 || len(next.rows) == 0 {
		return v5.CloudflareChains{}, errInput
	}
	groups, pending, count, err := buildGroups([]Batch{first, next})
	if err != nil {
		return v5.CloudflareChains{}, err
	}
	r := v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: count, Duplicates: first.deliveries + next.deliveries - count, Groups: len(groups)}
	for key, g := range groups {
		switch {
		case g.collision:
			r.Ambiguous++
		case !g.positions[0]:
			r.MissingFinal++
		case !g.contiguous():
			r.Gaps++
		default:
			if g.blocked {
				r.Block++
			} else {
				r.Other++
			}
			if pending[key] {
				r.Resolved++
			}
		}
	}
	return r, nil
}

// ChainWindow retains the private material for one export. Resolve Pins
// from independent custody before review, including the receiving account.
type ChainWindow struct {
	Batch                         Batch
	Frames, Checkpoint, Signature []byte
	Pins                          Recovery
}

// VerifyChains accepts adjacent authenticated windows for one receiver.
// Repeated events remain in the original frames. Deduplicate only in the
// projection. Counts cannot stand in for the two pinned source exports.
func VerifyChains(report []byte, first, next ChainWindow) error {
	expected, err := v5.DecodeCloudflareChains(report)
	if err != nil {
		return errInput
	}
	if err := verifyWindows([]ChainWindow{first, next}); err != nil {
		return errInput
	}
	got, err := reconcile(first.Batch, next.Batch)
	if err != nil || got != expected {
		return errInput
	}
	return nil
}

// Verify each original export before combining any observations. Require
// one receiver, one approved site and uninterrupted checkpoint order.
func verifyWindows(windows []ChainWindow) error {
	var previous time.Time
	var last Recovery
	for i, w := range windows {
		if w.Pins.Account != windows[0].Pins.Account || w.Batch.scope != windows[0].Batch.scope {
			return errInput
		}
		if i > 0 {
			if last.Expected != w.Pins.Context.Anchor || !last.Received.Before(w.Pins.Received) || previous.After(w.Pins.Received) {
				return errInput
			}
		}
		at, err := w.authenticate()
		if err != nil {
			return errInput
		}
		last, previous = w.Pins, at
	}
	return nil
}

func (w ChainWindow) authenticate() (time.Time, error) {
	if _, err := w.Batch.Recover(w.Frames, w.Checkpoint, w.Signature, w.Pins); err != nil {
		return time.Time{}, errInput
	}
	cp, err := v5.DecodeJournalCheckpoint(w.Checkpoint)
	if err != nil {
		return time.Time{}, errInput
	}
	return time.Parse(time.RFC3339Nano, cp.RecordedAt)
}
