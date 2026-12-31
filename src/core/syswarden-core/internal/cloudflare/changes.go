package cloudflare

import (
	"io"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
)

// Changes compares complete block groups before and after the last export.
// No input is treated as an ordered stream of firewall decisions.
func Changes(input io.Reader, scope config.CloudflareConfig) (v5.CloudflareChanges, error) {
	batches, err := readExports(input, scope)
	if err != nil {
		return v5.CloudflareChanges{}, err
	}
	return changes(batches)
}

func changes(batches []Batch) (v5.CloudflareChanges, error) {
	if len(batches) < 2 || len(batches) > v5.MaxCloudflareExports {
		return v5.CloudflareChanges{}, errInput
	}
	before, _, prior, err := buildGroups(batches[:len(batches)-1])
	if err != nil {
		return v5.CloudflareChanges{}, errInput
	}
	after, _, total, err := buildGroups(batches)
	if err != nil {
		return v5.CloudflareChanges{}, errInput
	}
	r := v5.CloudflareChanges{
		Schema: v5.CloudflareChangesSchema, Exports: len(batches),
		Deliveries: batches[len(batches)-1].deliveries, NewRecords: total - prior,
	}
	r.Repeats = r.Deliveries - r.NewRecords
	for key, g := range after {
		old := before[key]
		wasBlocked := old != nil && old.blocked && old.contiguous()
		isBlocked := g.blocked && g.contiguous()
		if wasBlocked {
			r.Previous++
		}
		if isBlocked {
			r.Current++
		}
		switch {
		case wasBlocked && isBlocked:
			r.Retained++
		case wasBlocked && g.collision:
			r.Ambiguous++
		case wasBlocked:
			r.Gaps++
		case isBlocked && old == nil:
			r.New++
		case isBlocked:
			r.Completed++
		}
	}
	return r, nil
}
