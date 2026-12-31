package cloudflare

import (
	"bytes"
	"io"
	"net/netip"
	"time"

	"syswarden-core/config"
)

// Comparison describes two private batches in the supplied order. It exposes
// neither the subjects nor the evidence needed to authorize a firewall write.
type Comparison struct {
	Schema      string `json:"schema"`
	FirstUnique int    `json:"first_unique"`
	NewRecords  int    `json:"new_records"`
	Duplicates  int    `json:"duplicate_deliveries"`
	Shared      int    `json:"records_in_both"`
	Blocks      int    `json:"new_final_blocks"`
	FirstSeen   int    `json:"new_blocked_addresses"`
	Returning   int    `json:"returning_blocked_addresses"`
	Unconfirmed int    `json:"unconfirmed_returns"`
}

// Compare expects two complete NDJSON exports with one empty line between
// them. Read each under the same approved zone and hostname. A missing final
// LF, extra section or late read error rejects both exports.
func Compare(input io.Reader, scope config.CloudflareConfig) (Comparison, error) {
	before, after, err := readPair(input, scope)
	if err != nil {
		return Comparison{}, err
	}
	return compare(before, after)
}

func readPair(input io.Reader, scope config.CloudflareConfig) (Batch, Batch, error) {
	if input == nil || !scope.ObservationSelected() {
		return Batch{}, Batch{}, errInput
	}
	const maxPair = 2*maxBytes + 1
	data, err := io.ReadAll(io.LimitReader(input, maxPair+1))
	if err != nil || len(data) > maxPair {
		return Batch{}, Batch{}, errInput
	}
	cut := bytes.Index(data, []byte("\n\n"))
	if cut < 0 {
		return Batch{}, Batch{}, errInput
	}
	before, err := Read(bytes.NewReader(data[:cut+1]), scope)
	if err != nil {
		return Batch{}, Batch{}, err
	}
	after, err := Read(bytes.NewReader(data[cut+2:]), scope)
	if err != nil {
		return Batch{}, Batch{}, err
	}
	return before, after, nil
}

type addressRay struct {
	address netip.Addr
	ray     string
}

func compare(before, after Batch) (Comparison, error) {
	c := Comparison{Schema: "syswarden.cloudflare-comparison.v1", FirstUnique: len(before.rows),
		Duplicates: before.deliveries - len(before.rows) + after.deliveries - len(after.rows)}
	seen := make(map[event]string, len(before.rows))
	last := make(map[netip.Addr]time.Time)
	rays := make(map[addressRay]bool)
	for _, r := range before.rows {
		seen[r.event] = r.action
		rays[addressRay{r.client, r.ray}] = true
		if r.index == 0 && r.action == "block" && r.at.After(last[r.client]) {
			last[r.client] = r.at
		}
	}
	// Count each subject once. An earlier delivery, tied second or reused
	// Ray ID alone cannot establish a later request. Neither input is sorted.
	confirmed := make(map[netip.Addr]bool)
	for _, r := range after.rows {
		if prior, ok := seen[r.event]; ok {
			if prior != r.action {
				return Comparison{}, errInput
			}
			c.Duplicates++
			c.Shared++
			continue
		}
		c.NewRecords++
		if r.index != 0 || r.action != "block" {
			continue
		}
		c.Blocks++
		later := r.at.After(last[r.client]) && !rays[addressRay{r.client, r.ray}]
		confirmed[r.client] = confirmed[r.client] || later
	}
	for ip, later := range confirmed {
		switch {
		case last[ip].IsZero():
			c.FirstSeen++
		case later:
			c.Returning++
		default:
			c.Unconfirmed++
		}
	}
	return c, nil
}
