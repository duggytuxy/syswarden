package v5

import (
	"bytes"
	"encoding/json"
	"errors"
)

const CloudflareChangesSchema = "syswarden.cloudflare-changes.v1"

// CloudflareChanges compares the first N-1 exports to all N exports.
// A block is a complete candidate request group, never an address ban.
type CloudflareChanges struct {
	Schema     string `json:"schema"`
	Exports    int    `json:"exports"`
	Deliveries int    `json:"last_deliveries"`
	NewRecords int    `json:"last_new_records"`
	Repeats    int    `json:"last_repeats"`
	Previous   int    `json:"previous_blocks"`
	Retained   int    `json:"retained_blocks"`
	New        int    `json:"new_group_blocks"`
	Completed  int    `json:"completed_blocks"`
	Gaps       int    `json:"lost_to_gap"`
	Ambiguous  int    `json:"lost_to_collision"`
	Current    int    `json:"current_blocks"`
}

var errCloudflareChanges = errors.New("invalid Cloudflare request changes")

func EncodeCloudflareChanges(r CloudflareChanges) ([]byte, error) {
	const batchLimit = 256
	if r.Schema != CloudflareChangesSchema || r.Exports < 2 || r.Exports > MaxCloudflareExports || r.Deliveries < 1 || r.Deliveries > batchLimit {
		return nil, errCloudflareChanges
	}
	for _, n := range []int{r.NewRecords, r.Repeats, r.Previous, r.Retained, r.New, r.Completed, r.Gaps, r.Ambiguous, r.Current} {
		if n < 0 || n > r.Exports*batchLimit {
			return nil, errCloudflareChanges
		}
	}
	// Completions need a distinct pre-existing incomplete group. Every
	// transition consumes at least one previously unseen record.
	if r.NewRecords+r.Repeats != r.Deliveries || r.Previous+r.Completed > (r.Exports-1)*batchLimit ||
		r.Retained+r.Gaps+r.Ambiguous != r.Previous || r.Retained+r.New+r.Completed != r.Current ||
		r.New+r.Completed+r.Gaps+r.Ambiguous > r.NewRecords {
		return nil, errCloudflareChanges
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func DecodeCloudflareChanges(data []byte) (CloudflareChanges, error) {
	var r CloudflareChanges
	if len(data) > 512 || json.Unmarshal(data, &r) != nil {
		return CloudflareChanges{}, errCloudflareChanges
	}
	encoded, err := EncodeCloudflareChanges(r)
	if err != nil || !bytes.Equal(encoded, data) {
		return CloudflareChanges{}, errCloudflareChanges
	}
	return r, nil
}
