package v5

import (
	"bytes"
	"encoding/json"
	"errors"
)

const BarracudaTimelineSchema = "syswarden.barracuda-timeline.v1"

// BarracudaTimeline partitions new DENY records by their time relative to
// the last denial for that client in the first export. No action is implied.
type BarracudaTimeline struct {
	Schema       string `json:"schema"`
	FirstDenials int    `json:"first_denials"`
	NewDenials   int    `json:"new_denials"`
	NoBaseline   int    `json:"no_prior_denial"`
	Earlier      int    `json:"earlier"`
	Equal        int    `json:"same_time"`
	Later        int    `json:"later"`
	Unordered    int    `json:"clock_conflict"`
	LaterClients int    `json:"clients_with_later_denials"`
}

var errTimeline = errors.New("invalid Barracuda timeline")

// EncodeBarracudaTimeline includes the single LF used on the review pipe.
func EncodeBarracudaTimeline(r BarracudaTimeline) ([]byte, error) {
	for _, n := range []int{r.FirstDenials, r.NewDenials, r.NoBaseline, r.Earlier, r.Equal, r.Later, r.Unordered, r.LaterClients} {
		if n < 0 || n > 256 {
			return nil, errTimeline
		}
	}
	if r.Schema != BarracudaTimelineSchema || r.NoBaseline+r.Earlier+r.Equal+r.Later+r.Unordered != r.NewDenials ||
		(r.FirstDenials == 0 && r.NewDenials != r.NoBaseline) ||
		r.LaterClients > min(r.FirstDenials, r.Later) || (r.LaterClients == 0) != (r.Later == 0) {
		return nil, errTimeline
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func DecodeBarracudaTimeline(data []byte) (BarracudaTimeline, error) {
	var r BarracudaTimeline
	if len(data) > 512 || json.Unmarshal(data, &r) != nil {
		return BarracudaTimeline{}, errTimeline
	}
	expected, err := EncodeBarracudaTimeline(r)
	if err != nil || !bytes.Equal(data, expected) {
		return BarracudaTimeline{}, errTimeline
	}
	return r, nil
}
