package v5

import (
	"bytes"
	"encoding/json"
	"errors"
)

const (
	CloudflareReplaySchema = "syswarden.cloudflare-replay.v1"
	MaxCloudflareExports   = 8
)

// CloudflareReplay partitions candidate groups after combining every export.
// A final block describes the supplied matches, never a client IP ban.
type CloudflareReplay struct {
	Schema     string `json:"schema"`
	Exports    int    `json:"exports"`
	Deliveries int    `json:"deliveries"`
	Unique     int    `json:"unique_records"`
	Within     int    `json:"within_export_repeats"`
	Prior      int    `json:"prior_export_repeats"`
	Groups     int    `json:"groups"`
	Ambiguous  int    `json:"ambiguous_index"`
	Missing    int    `json:"missing_final"`
	Gaps       int    `json:"index_gap"`
	Blocks     int    `json:"final_block"`
	Other      int    `json:"other_final"`
	Clients    int    `json:"blocked_client_addresses"`
	Repeated   int    `json:"addresses_with_repeat_blocks"`
}

var errCloudflareReplay = errors.New("invalid Cloudflare replay counts")

func EncodeCloudflareReplay(r CloudflareReplay) ([]byte, error) {
	if r.Schema != CloudflareReplaySchema || r.Exports < 2 || r.Exports > MaxCloudflareExports {
		return nil, errCloudflareReplay
	}
	const batchLimit = 256
	for _, n := range []int{r.Deliveries, r.Unique, r.Within, r.Prior, r.Groups, r.Ambiguous, r.Missing, r.Gaps, r.Blocks, r.Other, r.Clients, r.Repeated} {
		if n < 0 || n > r.Exports*batchLimit {
			return nil, errCloudflareReplay
		}
	}
	// Every export has at least one match. A previous ID can count only
	// once per later export. Each collision or interior gap needs two rows.
	if r.Deliveries != r.Unique+r.Within+r.Prior || r.Unique+r.Prior < r.Exports ||
		r.Prior > (r.Exports-1)*min(batchLimit, r.Unique) || r.Groups == 0 ||
		r.Groups != r.Ambiguous+r.Missing+r.Gaps+r.Blocks+r.Other ||
		r.Groups+r.Ambiguous+r.Gaps > r.Unique ||
		(r.Clients == 0) != (r.Blocks == 0) || r.Clients > r.Blocks ||
		r.Repeated > min(r.Clients, r.Blocks-r.Clients) {
		return nil, errCloudflareReplay
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func DecodeCloudflareReplay(data []byte) (CloudflareReplay, error) {
	var r CloudflareReplay
	if len(data) > 512 || json.Unmarshal(data, &r) != nil {
		return CloudflareReplay{}, errCloudflareReplay
	}
	wire, err := EncodeCloudflareReplay(r)
	if err != nil || !bytes.Equal(wire, data) {
		return CloudflareReplay{}, errCloudflareReplay
	}
	return r, nil
}
