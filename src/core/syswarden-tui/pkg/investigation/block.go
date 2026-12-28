package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// This private attachment belongs to one exact investigation. A node ID
// alone is insufficient even when the visible row looks unchanged.
type blockFrame struct {
	Schema, Scope, Investigation  string
	Revision                      uint64
	At, Until                     int64
	Cluster, Node, Epoch          string
	Action, Attempt, History      string
	Address, Layer, Reason, State string
	Observed, Expires             string
	AttemptUntil                  int64  `json:",omitempty"`
	ExpiryRelation                string `json:",omitempty"`
	RecordedAt                    string `json:",omitempty"`
}

func (v *View) clearBlock() {
	v.block = blockFrame{}
	v.showBlock = false
}

func (b blockFrame) valid(v *View, now time.Time) bool {
	f := v.snapshot
	r := f.Rows[v.index]
	at := now.Unix()
	if b.Scope != f.Scope || b.Revision != f.Revision ||
		b.Investigation != hex.EncodeToString(v.frameSHA256[:]) || !pin(b.Investigation) ||
		b.Cluster != r.Cluster || b.Node != r.Node || b.Epoch != r.Epoch ||
		r.History == "" || b.Action != r.Action || b.Attempt != r.Attempt || b.History != r.History ||
		r.Report != "present" || r.Cached || r.Clock != "synchronized" || r.Reachability != "reachable" ||
		b.At < f.At || b.At > at || b.Until <= at || b.Until > b.At+maxAge || b.Until > lastSecond ||
		at >= r.Until || at-f.At >= maxAge || !id.MatchString(b.Reason) ||
		!slices.Contains([]string{"L2", "L3", "L4", "L5", "L6", "L7"}, b.Layer) {
		return false
	}
	ip, err := netip.ParseAddr(b.Address)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != b.Address {
		return false
	}
	observed, err := time.Parse(time.RFC3339Nano, b.Observed)
	if err != nil || observed.Unix() < 0 || observed.UTC().Format(time.RFC3339Nano) != b.Observed ||
		observed.After(now.UTC()) || observed.Unix() > b.At || b.Until > observed.Add(24*time.Hour).Unix() {
		return false
	}
	// Even a verified history cannot carry an earlier observation across
	// the attempt deadline. Reject an overlong attachment on receipt.
	if observed.Unix() < r.EffectUntil && b.Until > r.EffectUntil ||
		b.History == "expired" && (r.EffectUntil == 0 || r.EffectUntil > f.At) {
		return false
	}
	if b.State != "effective" && b.State != "absent" || b.State == "absent" && b.Expires != "" {
		return false
	}
	var expiry time.Time
	if b.Expires != "" {
		expiry, err = time.Parse(time.RFC3339Nano, b.Expires)
		if err != nil || expiry.UTC().Format(time.RFC3339Nano) != b.Expires || expiry.Unix() < b.Until {
			return false
		}
	}
	if b.Schema != "syswarden.block-detail.v3" && b.RecordedAt != "" {
		return false
	}
	switch b.Schema {
	case "syswarden.block-detail.v1":
		return b.AttemptUntil == 0 && b.ExpiryRelation == ""
	case "syswarden.block-detail.v2":
	case "syswarden.block-detail.v3":
		// The measurement can follow the investigation. The recorded
		// outcome must belong to the history visible at that exact time.
		recorded, err := time.Parse(time.RFC3339Nano, b.RecordedAt)
		if err != nil || recorded.Unix() < 0 || recorded.UTC().Format(time.RFC3339Nano) != b.RecordedAt ||
			recorded.After(time.Unix(f.At, 0)) || recorded.After(observed) ||
			b.History == "expired" && recorded.Before(time.Unix(r.EffectUntil, 0)) {
			return false
		}
	default:
		return false
	}
	if b.AttemptUntil != r.EffectUntil {
		return false
	}
	// A mismatched comparison invalidates the entire attachment. Never
	// repair a producer verdict or silently display it as a v1 detail.
	deadline := time.Unix(b.AttemptUntil, 0)
	switch {
	case b.AttemptUntil == 0:
		return b.ExpiryRelation == "no_deadline"
	case b.State == "absent":
		return b.ExpiryRelation == "absent"
	case expiry.IsZero():
		return b.ExpiryRelation == "no_expiry"
	case expiry.Before(deadline):
		return b.ExpiryRelation == "earlier"
	case expiry.After(deadline):
		return b.ExpiryRelation == "later"
	default:
		return b.ExpiryRelation == "aligned"
	}
}

func (b blockFrame) expiryAdvice() string {
	switch b.ExpiryRelation {
	case "earlier", "later":
		// The validated v2 or v3 detail carries both exact endpoints.
		// Subtract them directly, before rounding either display timer.
		expiry, _ := time.Parse(time.RFC3339Nano, b.Expires)
		deadline := time.Unix(b.AttemptUntil, 0)
		if b.ExpiryRelation == "earlier" {
			return "Reported expiry precedes the attempt deadline by " + blockInterval(deadline.Sub(expiry)) + ". Recheck at expiry."
		}
		return "Reported expiry follows the attempt deadline by " + blockInterval(expiry.Sub(deadline)) + ". Check ownership."
	case "aligned":
		return "Reported expiry matches the attempt deadline. Difference: 0s. Recheck then."
	case "no_expiry":
		return "No control expiry for this timed attempt. Check ownership."
	case "absent":
		return "No expiry to compare. Absence applies only to this owner."
	case "no_deadline":
		return "No attempt deadline supplied for comparison."
	default:
		return ""
	}
}

// AttachBlock requires a fresh authenticated digest for this disclosure.
// Drop the previous selection even when the new read is refused.
func (v *View) AttachBlock(raw []byte, expected [32]byte, now time.Time) error {
	v.clearBlock()
	v.advance(now)
	var b blockFrame
	if !v.detail || v.paused || len(v.snapshot.Rows) == 0 || v.snapshot.Revision != v.revision ||
		len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		json.Unmarshal(raw, &b) != nil || !b.valid(v, now) {
		return ErrFrame
	}
	encoded, err := json.Marshal(b)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrFrame
	}
	b.Until = min(b.Until, v.snapshot.Rows[v.index].Until, v.snapshot.At+maxAge)
	v.block = b
	return nil
}

func blockInterval(d time.Duration) string {
	if d == 0 {
		return "0s"
	}
	if d < time.Second {
		return "under 1s"
	}
	if d > 24*time.Hour {
		return "over 24h"
	}
	return d.Truncate(time.Second).String()
}

func (b blockFrame) lines(now time.Time, attemptUntil int64) []string {
	// The attachment has already passed the independent expiry checks.
	observed, _ := time.Parse(time.RFC3339Nano, b.Observed)
	end := time.Unix(b.Until, 0).UTC()
	expiry := b.Expires
	if b.State == "absent" {
		expiry = "not applicable"
	} else if expiry == "" {
		expiry = "no expiry"
	} else {
		until, _ := time.Parse(time.RFC3339Nano, expiry)
		expiry += " | Time to expiry: " + blockInterval(until.Sub(now))
	}
	control := "Selected control only: " + b.State
	if attemptUntil > 0 {
		control += " | Attempt deadline: " + time.Unix(attemptUntil, 0).UTC().Format(time.RFC3339)
	}
	lines := []string{
		"Block decision | Layer: " + b.Layer + " | Recorded outcome: " + b.History,
		"Source IP: " + b.Address,
		control,
	}
	if b.RecordedAt != "" {
		recorded, _ := time.Parse(time.RFC3339Nano, b.RecordedAt)
		lines = append(lines, "Recorded: "+b.RecordedAt+" | Outcome to observation: "+blockInterval(observed.Sub(recorded)))
	}
	return append(lines,
		fmt.Sprintf("Observed: %s | Age at draw: %s", b.Observed, blockInterval(now.Sub(observed))),
		"Control expiry: "+expiry,
		"Review ends: "+end.Format(time.RFC3339)+" | Left at draw: "+blockInterval(end.Sub(now)),
	)
}
