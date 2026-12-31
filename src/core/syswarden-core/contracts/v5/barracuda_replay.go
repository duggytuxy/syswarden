package v5

import (
	"bytes"
	"encoding/json"
	"errors"
)

const (
	BarracudaReplaySchema = "syswarden.barracuda-replay.v1"
	MaxBarracudaWindows   = 8
)

// BarracudaReplay counts observations across non-overlapping pairs of exports.
// A lock report is a field in a log, never a confirmation from the provider.
type BarracudaReplay struct {
	Schema       string `json:"schema"`
	Windows      int    `json:"windows"`
	Deliveries   int    `json:"deliveries"`
	Unique       int    `json:"unique_records"`
	LocalRepeats int    `json:"within_window_repeats"`
	PriorRepeats int    `json:"prior_window_repeats"`
	Denials      int    `json:"request_denials"`
	LockReports  int    `json:"denials_reporting_lock"`
	Clients      int    `json:"clients_reporting_lock"`
	Returning    int    `json:"clients_reporting_lock_again"`
}

var errReplay = errors.New("invalid Barracuda replay counts")

func EncodeBarracudaReplay(r BarracudaReplay) ([]byte, error) {
	if r.Schema != BarracudaReplaySchema || r.Windows < 2 || r.Windows > MaxBarracudaWindows {
		return nil, errReplay
	}
	const recordsPerWindow = 2 * 256
	for _, n := range []int{r.Deliveries, r.Unique, r.LocalRepeats, r.PriorRepeats, r.Denials, r.LockReports, r.Clients, r.Returning} {
		if n < 0 || n > r.Windows*recordsPerWindow {
			return nil, errReplay
		}
	}
	// Each pair has two nonempty exports. Every window contributes a
	// distinct record locally, even when all of its IDs are repeats.
	if r.Deliveries < 2*r.Windows || r.Unique == 0 ||
		r.Deliveries != r.Unique+r.LocalRepeats+r.PriorRepeats ||
		r.Unique+r.PriorRepeats < r.Windows ||
		r.PriorRepeats > (r.Windows-1)*min(r.Unique, recordsPerWindow) ||
		r.Denials > r.Unique || r.LockReports > r.Denials ||
		r.Clients > r.LockReports || (r.Clients == 0) != (r.LockReports == 0) ||
		r.Returning > min(r.Clients, r.LockReports-r.Clients) {
		return nil, errReplay
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func DecodeBarracudaReplay(data []byte) (BarracudaReplay, error) {
	var r BarracudaReplay
	if len(data) > 512 || json.Unmarshal(data, &r) != nil {
		return BarracudaReplay{}, errReplay
	}
	wire, err := EncodeBarracudaReplay(r)
	if err != nil || !bytes.Equal(wire, data) {
		return BarracudaReplay{}, errReplay
	}
	return r, nil
}
