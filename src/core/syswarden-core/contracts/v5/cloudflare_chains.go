package v5

import (
	"bytes"
	"encoding/json"
	"errors"
)

const CloudflareChainsSchema = "syswarden.cloudflare-chains.v1"

// CloudflareChains counts candidate match groups across two finite exports.
// A group describes the supplied records only. It cannot identify a request
// uniquely or confer authority to change firewall policy.
type CloudflareChains struct {
	Schema       string `json:"schema"`
	Unique       int    `json:"unique_records"`
	Duplicates   int    `json:"duplicate_deliveries"`
	Groups       int    `json:"groups"`
	Ambiguous    int    `json:"ambiguous_index"`
	MissingFinal int    `json:"missing_final"`
	Gaps         int    `json:"index_gap"`
	Block        int    `json:"final_block"`
	Other        int    `json:"other_final"`
	Resolved     int    `json:"gaps_resolved_in_second_export"`
}

var errCloudflareChains = errors.New("invalid Cloudflare match counts")

// EncodeCloudflareChains returns the exact LF-terminated operator report.
// Two exports contain at most 256 deliveries each. Each collision, interior
// gap or resolved group needs at least one record beyond the first.
func EncodeCloudflareChains(r CloudflareChains) ([]byte, error) {
	for _, n := range []int{r.Unique, r.Duplicates, r.Groups, r.Ambiguous, r.MissingFinal, r.Gaps, r.Block, r.Other, r.Resolved} {
		if n < 0 || n > 512 {
			return nil, errCloudflareChains
		}
	}
	if r.Schema != CloudflareChainsSchema || r.Groups == 0 || r.Unique+r.Duplicates < 2 || r.Unique+r.Duplicates > 512 ||
		r.Groups != r.Ambiguous+r.MissingFinal+r.Gaps+r.Block+r.Other ||
		r.Groups+r.Ambiguous+r.Gaps+r.Resolved > r.Unique || r.Resolved > r.Block+r.Other || r.Resolved > 256 {
		return nil, errCloudflareChains
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func DecodeCloudflareChains(data []byte) (CloudflareChains, error) {
	var r CloudflareChains
	if len(data) > 512 || json.Unmarshal(data, &r) != nil {
		return CloudflareChains{}, errCloudflareChains
	}
	canonical, err := EncodeCloudflareChains(r)
	if err != nil || !bytes.Equal(canonical, data) {
		return CloudflareChains{}, errCloudflareChains
	}
	return r, nil
}
