package v5

import (
	"bytes"
	"encoding/json"
	"time"
)

const (
	NativeForwardSchema = "syswarden.enforcement.v2"
	NativeForwardScope  = "nft-input-ingress-forward"
)

// NativeForward records local and forwarded ban topology in one observation.
// The forward layer describes structure only. It cannot prove packet delivery.
type NativeForward struct {
	Schema         string `json:"schema"`
	Scope          string `json:"scope"`
	CapturedUnixMS int64  `json:"captured_unix_ms"`
	Generation     uint32 `json:"generation"`
	Input          string `json:"input"`
	Ingress        string `json:"ingress"`
	Forward        string `json:"forward"`
}

func (r NativeForward) localTopology() NativeTopology {
	return NativeTopology{
		Schema: NativeTopologySchema, Scope: NativeTopologyScope,
		CapturedUnixMS: r.CapturedUnixMS, Generation: r.Generation,
		Input: r.Input, Ingress: r.Ingress,
	}
}

func (r NativeForward) valid() bool {
	if r.Schema != NativeForwardSchema || r.Scope != NativeForwardScope || !r.localTopology().valid() {
		return false
	}
	if r.Generation == 0 {
		return r.Forward == "unknown"
	}
	if r.Input == "missing" {
		// Input and forward share the same absent table.
		return r.Forward == "missing"
	}
	return member("matched", "mismatch", "missing", "unknown")(r.Forward)
}

// EncodeNativeForward emits compact v2 fields in declaration order.
func EncodeNativeForward(r NativeForward) ([]byte, error) {
	if !r.valid() {
		return nil, ErrNativeTopology
	}
	return json.Marshal(r)
}

// DecodeNativeForward requires the exact canonical bytes, including field
// names and order. Extra or duplicate fields invalidate the whole receipt.
func DecodeNativeForward(data []byte) (NativeForward, error) {
	var r NativeForward
	if len(data) == 0 || len(data) > MaxNativeTopologyBytes || json.Unmarshal(data, &r) != nil {
		return NativeForward{}, ErrNativeTopology
	}
	wire, err := EncodeNativeForward(r)
	if err != nil || !bytes.Equal(data, wire) {
		return NativeForward{}, ErrNativeTopology
	}
	return r, nil
}

// NativeForwardView keeps local status independent of the forward layer.
type NativeForwardView struct {
	Status, Input, Ingress, Forward string
}

// Evaluate applies the same trusted acquisition window to all three layers.
// Reevaluate at delivery time to withhold expired observations.
func (r NativeForward) Evaluate(now time.Time, earliestUnixMS int64) NativeForwardView {
	if !r.valid() {
		return NativeForwardView{Status: "unknown", Forward: "unknown"}
	}
	local := r.localTopology().Evaluate(now, earliestUnixMS)
	forward := r.Forward
	if local.Status == "unknown" || local.Status == Stale {
		forward = local.Status
	}
	return NativeForwardView{Status: local.Status, Input: local.Input, Ingress: local.Ingress, Forward: forward}
}
