package v5

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

// A topology receipt records one bounded read of the dynamic ban structure.
// It is neither an action outcome nor a ControlSnapshot. Scope excludes
// element membership, configured policy equivalence and packet delivery.
const (
	NativeTopologySchema   = "syswarden.enforcement.v1"
	NativeTopologyScope    = "nft-input-ingress"
	NativeTopologyLifetime = 30 * time.Second
	MaxNativeTopologyBytes = 512
)

var ErrNativeTopology = errors.New("invalid native topology receipt")

// NativeTopology has no self-asserted host identity. Bind it to the authorized
// node, boot, observer and read scope through the trusted acquisition channel.
type NativeTopology struct {
	Schema         string `json:"schema"`
	Scope          string `json:"scope"`
	CapturedUnixMS int64  `json:"captured_unix_ms"`
	Generation     uint32 `json:"generation"`
	Input          string `json:"input"`
	Ingress        string `json:"ingress"`
}

func (r NativeTopology) valid() bool {
	if r.Schema != NativeTopologySchema || r.Scope != NativeTopologyScope ||
		r.CapturedUnixMS < 1 || r.CapturedUnixMS > 253402300799999 {
		return false
	}
	if r.Generation == 0 {
		return r.Input == "unknown" && r.Ingress == "unknown"
	}
	valid := member("matched", "mismatch", "missing")
	return valid(r.Input) && valid(r.Ingress)
}

// DecodeNativeTopology accepts only exact compact encodings. Missing fields,
// duplicate names, aliases, alternative order and trailing data all fail.
func DecodeNativeTopology(data []byte) (NativeTopology, error) {
	var r NativeTopology
	if len(data) == 0 || len(data) > MaxNativeTopologyBytes || json.Unmarshal(data, &r) != nil {
		return NativeTopology{}, ErrNativeTopology
	}
	wire, err := EncodeNativeTopology(r)
	if err != nil || !bytes.Equal(data, wire) {
		return NativeTopology{}, ErrNativeTopology
	}
	return r, nil
}

func EncodeNativeTopology(r NativeTopology) ([]byte, error) {
	if !r.valid() {
		return nil, ErrNativeTopology
	}
	return json.Marshal(r)
}

// NativeTopologyView is a display value for one read. A consumer must resolve
// it again at delivery time. Withhold previously matched layers after expiry.
type NativeTopologyView struct {
	Status, Input, Ingress string
}

// The same trusted acquisition interval applies to every receipt version.
func nativeCaptureInRange(now time.Time, earliestUnixMS, capturedUnixMS int64) bool {
	return now.UTC().Year() >= 1970 && now.UTC().Year() <= 9999 && earliestUnixMS > 0 &&
		earliestUnixMS <= now.UnixMilli() && capturedUnixMS <= now.UnixMilli()
}

// Evaluate requires the trusted acquisition window for this exact receipt.
// Use a verified request start or a conservative independent lower bound on
// capture time. Receipt arrival alone cannot make old observations fresh.
func (r NativeTopology) Evaluate(now time.Time, earliestUnixMS int64) NativeTopologyView {
	v := NativeTopologyView{Status: "unknown"}
	if !r.valid() || !nativeCaptureInRange(now, earliestUnixMS, r.CapturedUnixMS) {
		return v
	}
	if now.UnixMilli()-min(earliestUnixMS, r.CapturedUnixMS) >= NativeTopologyLifetime.Milliseconds() {
		v.Status = Stale
		return v
	}
	if r.Generation == 0 {
		return v
	}
	v.Input, v.Ingress = r.Input, r.Ingress
	switch {
	case r.Input == "matched" && r.Ingress == "matched":
		v.Status = "matched"
	case r.Input == "missing" && r.Ingress == "missing":
		v.Status = "unavailable"
	default:
		v.Status = "degraded"
	}
	return v
}
