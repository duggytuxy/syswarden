package v5

import (
	"bytes"
	"encoding/json"
	"time"
)

const (
	NativeDeclaredSchema = "syswarden.enforcement.v3"
	NativeDeclaredScope  = "nft-input-ingress-forward-declared"
)

// NativeDeclared adds one opt-in structural comparison to a single
// generation-bound observation. It carries no service identifiers.
type NativeDeclared struct {
	Schema         string `json:"schema"`
	Scope          string `json:"scope"`
	CapturedUnixMS int64  `json:"captured_unix_ms"`
	Generation     uint32 `json:"generation"`
	Input          string `json:"input"`
	Ingress        string `json:"ingress"`
	Forward        string `json:"forward"`
	Declared       string `json:"declared"`
}

func (r NativeDeclared) forwardTopology() NativeForward {
	return NativeForward{Schema: NativeForwardSchema, Scope: NativeForwardScope, CapturedUnixMS: r.CapturedUnixMS, Generation: r.Generation, Input: r.Input, Ingress: r.Ingress, Forward: r.Forward}
}

func (r NativeDeclared) valid() bool {
	if r.Schema != NativeDeclaredSchema || r.Scope != NativeDeclaredScope || !r.forwardTopology().valid() {
		return false
	}
	switch r.Input {
	case "matched":
		return member("matched", "mismatch", "unknown")(r.Declared)
	case "mismatch":
		return member("mismatch", "unknown")(r.Declared)
	case "missing":
		return r.Declared == "missing"
	default:
		return r.Declared == "unknown"
	}
}

// EncodeNativeDeclared enforces the shared table constraints before encoding.
func EncodeNativeDeclared(r NativeDeclared) ([]byte, error) {
	if !r.valid() {
		return nil, ErrNativeTopology
	}
	return json.Marshal(r)
}

// DecodeNativeDeclared accepts only canonical v3 bytes, including field order.
func DecodeNativeDeclared(data []byte) (NativeDeclared, error) {
	var r NativeDeclared
	if len(data) == 0 || len(data) > MaxNativeTopologyBytes || json.Unmarshal(data, &r) != nil {
		return NativeDeclared{}, ErrNativeTopology
	}
	canonical, err := EncodeNativeDeclared(r)
	if err != nil || !bytes.Equal(data, canonical) {
		return NativeDeclared{}, ErrNativeTopology
	}
	return r, nil
}

// NativeDeclaredView reports local, forward and rule results independently.
type NativeDeclaredView struct {
	NativeForwardView
	Declared string
}

// Evaluate withholds every detail after the common acquisition deadline.
func (r NativeDeclared) Evaluate(now time.Time, earliestUnixMS int64) NativeDeclaredView {
	if !r.valid() {
		return NativeDeclaredView{NativeForwardView: NativeForwardView{Status: "unknown", Forward: "unknown"}, Declared: "unknown"}
	}
	f := r.forwardTopology().Evaluate(now, earliestUnixMS)
	d := r.Declared
	if f.Status == "unknown" || f.Status == Stale {
		d = f.Status
	}
	return NativeDeclaredView{NativeForwardView: f, Declared: d}
}
