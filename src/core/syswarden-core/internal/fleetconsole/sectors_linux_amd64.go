package fleetconsole

import (
	"strconv"

	v5 "syswarden-core/contracts/v5"
)

type sector struct {
	Class              string
	Count, Gap, Offset uint64
}

// Match the canonical 63-bit decimal counts in the rate snapshot contract.
func sectorCount(raw string) (uint64, bool) {
	if len(raw) == 0 || len(raw) > 19 || len(raw) > 1 && raw[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 63)
	return n, err == nil
}

// sectors uses the authorized integer partition for SVG path units. Rounded
// percentage labels can sum to 99.99 or 100.01 and must never size the arcs.
func sectors(card v5.FleetRateCard) ([]sector, bool) {
	eligible, eligibleOK := sectorCount(card.Eligible)
	excluded, excludedOK := sectorCount(card.Excluded)
	minimum, minimumOK := sectorCount(card.Minimum)
	if !eligibleOK || !excludedOK || !minimumOK || minimum == 0 ||
		eligible > v5.MaxNodeRateMembers || excluded > v5.MaxNodeRateMembers-eligible {
		return nil, false
	}
	if eligible < minimum {
		return nil, card.Rate == (v5.Field{State: v5.Unavailable}) &&
			card.Matched == "" && card.OtherCount == "" && card.UnknownCount == "" && card.StaleCount == "" &&
			card.Other.Value == "" && card.Unknown.Value == "" && card.Stale.Value == ""
	}
	if card.Rate.Value == "" || (card.Rate.State != v5.Present && card.Rate.State != v5.Partial && card.Rate.State != v5.Stale) {
		return nil, false
	}
	parts := [...]struct{ class, count string }{
		{"matched", card.Matched}, {"other", card.OtherCount},
		{"unknown", card.UnknownCount}, {"stale", card.StaleCount},
	}
	var offset uint64
	arcs := make([]sector, 0, len(parts))
	for _, part := range parts {
		n, ok := sectorCount(part.count)
		if !ok || n > eligible-offset {
			return nil, false
		}
		if n > 0 {
			arcs = append(arcs, sector{part.class, n, eligible - n, offset})
			offset += n
		}
	}
	if offset != eligible {
		return nil, false
	}
	return arcs, true
}
