package v5

import (
	"bytes"
	"encoding/json"
	"errors"
)

const BarracudaFramesSchema = "syswarden.barracuda-frames.v1"

// BarracudaFrames describes one finite application export. Only first
// occurrences contribute to the family and action counts. Neither a lock
// indication nor a denial establishes an active address decision.
type BarracudaFrames struct {
	Schema        string `json:"schema"`
	Frames        int    `json:"frames"`
	Duplicates    int    `json:"duplicate_deliveries"`
	IPv4          int    `json:"unique_ipv4_records"`
	IPv6          int    `json:"unique_ipv6_records"`
	Denials       int    `json:"request_denials"`
	LockedDenials int    `json:"denials_with_lock_report"`
	OtherLocks    int    `json:"other_lock_reports"`
	Clients       int    `json:"clients_with_denied_lock_reports"`
}

var errBarracudaFrames = errors.New("invalid Barracuda frame summary")

func EncodeBarracudaFrames(r BarracudaFrames) ([]byte, error) {
	if r.Schema != BarracudaFramesSchema || r.Frames < 1 || r.Frames > 256 {
		return nil, errBarracudaFrames
	}
	for _, n := range []int{r.Duplicates, r.IPv4, r.IPv6, r.Denials, r.LockedDenials, r.OtherLocks, r.Clients} {
		if n < 0 || n > r.Frames {
			return nil, errBarracudaFrames
		}
	}
	unique := r.IPv4 + r.IPv6
	if unique == 0 || unique+r.Duplicates != r.Frames || r.Denials+r.OtherLocks > unique ||
		r.LockedDenials > r.Denials || r.Clients > r.LockedDenials ||
		(r.Clients == 0) != (r.LockedDenials == 0) ||
		(r.LockedDenials > max(r.IPv4, r.IPv6) && r.Clients < 2) {
		return nil, errBarracudaFrames
	}
	wire, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(wire, '\n'), nil
}

func DecodeBarracudaFrames(wire []byte) (BarracudaFrames, error) {
	var r BarracudaFrames
	if len(wire) > 512 || json.Unmarshal(wire, &r) != nil {
		return BarracudaFrames{}, errBarracudaFrames
	}
	data, err := EncodeBarracudaFrames(r)
	if err != nil || !bytes.Equal(data, wire) {
		return BarracudaFrames{}, errBarracudaFrames
	}
	return r, nil
}
