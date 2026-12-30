package barracuda

import (
	"net/netip"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// Timeline uses a fixed baseline so neither export needs to be sorted.
// First and next are already scoped and deduplicated by ReadPair.
func (p Pair) Timeline() (v5.BarracudaTimeline, error) {
	if len(p.first.rows) == 0 {
		return v5.BarracudaTimeline{}, errInput
	}
	latest := make(map[netip.Addr]time.Time)
	r := v5.BarracudaTimeline{Schema: v5.BarracudaTimelineSchema}
	for _, row := range p.first.rows {
		if row.action != "DENY" {
			continue
		}
		r.FirstDenials++
		if row.at.After(latest[row.client]) {
			latest[row.client] = row.at
		}
	}
	later := make(map[netip.Addr]struct{})
	for _, row := range p.next.rows {
		if row.action != "DENY" {
			continue
		}
		r.NewDenials++
		at, ok := latest[row.client]
		switch {
		case !ok:
			r.NoBaseline++
		case at.After(p.firstAt) || row.at.After(p.nextAt):
			r.Unordered++
		case row.at.Before(at):
			r.Earlier++
		case row.at.Equal(at):
			r.Equal++
		default:
			r.Later++
			later[row.client] = struct{}{}
		}
	}
	r.LaterClients = len(later)
	return r, nil
}

// VerifyTimeline checks the exact published counts against a recovered
// history. Identical counts can describe different exports. The independent
// input digest and checkpoint used by Recover remain necessary.
func (h History) VerifyTimeline(data []byte) error {
	reported, err := v5.DecodeBarracudaTimeline(data)
	if err != nil {
		return err
	}
	expected, err := h.pair.Timeline()
	if err != nil || reported != expected {
		return errInput
	}
	return nil
}
