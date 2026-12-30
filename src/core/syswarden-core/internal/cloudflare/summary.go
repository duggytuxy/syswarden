package cloudflare

import "net/netip"

// Summary contains only counts for the selected export. A client here means
// one observed address, which can be shared by multiple visitors.
type Summary struct {
	Schema     string `json:"schema"`
	Unique     int    `json:"unique_records"`
	Duplicates int    `json:"duplicate_deliveries"`
	Earlier    int    `json:"nonfinal_matches"`
	Blocks     int    `json:"final_block_records"`
	Clients    int    `json:"blocked_client_addresses"`
	Repeated   int    `json:"addresses_with_repeat_blocks"`
	SharedRays int    `json:"ray_ids_with_multiple_records"`
}

// Count a repeat only across different Ray IDs and different UTC seconds.
// One match chain, one retry or a colliding Ray ID alone is insufficient.
func (b Batch) Summary() Summary {
	s := Summary{Schema: "syswarden.cloudflare-observation.v1", Unique: len(b.rows), Duplicates: b.deliveries - len(b.rows)}
	rays := make(map[string]int)
	blocks := make(map[netip.Addr][]event)
	for _, r := range b.rows {
		rays[r.ray]++
		if rays[r.ray] == 2 {
			s.SharedRays++
		}
		if r.index != 0 {
			s.Earlier++
			continue
		}
		if r.action != "block" {
			continue
		}
		s.Blocks++
		blocks[r.client] = append(blocks[r.client], r.event)
	}
	s.Clients = len(blocks)
	for _, events := range blocks {
		if hasRepeat(events) {
			s.Repeated++
		}
	}
	return s
}

// If different rows witness a change of time and a change of Ray ID
// relative to the first, those two rows themselves form a distinct pair.
func hasRepeat(events []event) bool {
	if len(events) < 2 {
		return false
	}
	first := events[0]
	var otherRay, otherTime bool
	for _, e := range events[1:] {
		otherRay = otherRay || e.ray != first.ray
		otherTime = otherTime || !e.at.Equal(first.at)
	}
	return otherRay && otherTime
}
