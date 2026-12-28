package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// EnforcementSelection must come from an independent authorization of this
// exact delivery. The receipt itself carries neither node nor viewer identity.
type EnforcementSelection struct {
	Scope                string
	Revision             uint64
	Cluster, Node, Epoch string
	Digest               [sha256.Size]byte
	// EarliestUnixMS bounds capture time on the trusted collector clock.
	EarliestUnixMS int64
	// IncludeForward permits v2. Both permissions require v3.
	// The default authorizes only v1. Neither version may be substituted.
	IncludeForward  bool
	IncludeDeclared bool
}

const (
	enforcementDeclaredSchema = "syswarden.enforcement.v3"
	enforcementForwardSchema  = "syswarden.enforcement.v2"
	enforcementAgeMS          = 30_000
	maxEnforcementTime        = lastSecond*1000 + 999
)

type enforcementReceipt struct {
	Schema     string `json:"schema"`
	Scope      string `json:"scope"`
	Captured   int64  `json:"captured_unix_ms"`
	Generation uint32 `json:"generation"`
	Input      string `json:"input"`
	Ingress    string `json:"ingress"`
	Forward    string `json:"forward,omitempty"` // Absent in v1, mandatory from v2.
	Declared   string `json:"declared,omitempty"`
	ageFrom    int64  // Local freshness bound, never part of the receipt bytes.
}

func observedLayer(s string) bool {
	return s == "matched" || s == "missing" || s == "mismatch"
}

func (r enforcementReceipt) valid() bool {
	if r.Captured <= 0 || r.Captured > maxEnforcementTime {
		return false
	}
	if r.Generation == 0 {
		if r.Input != "unknown" || r.Ingress != "unknown" {
			return false
		}
	} else if !observedLayer(r.Input) || !observedLayer(r.Ingress) {
		return false
	}
	if r.Schema == enforcementDeclaredSchema {
		if r.Scope != "nft-input-ingress-forward-declared" || !validDeclaredReading(r.Input, r.Declared) {
			return false
		}
		// Check all of the existing v2 constraints below as well.
		r.Schema, r.Scope = enforcementForwardSchema, "nft-input-ingress-forward"
	} else if r.Declared != "" {
		return false
	}
	switch r.Schema {
	case "syswarden.enforcement.v1":
		return r.Scope == "nft-input-ingress" && r.Forward == ""
	case enforcementForwardSchema:
		if r.Scope != "nft-input-ingress-forward" {
			return false
		}
		if r.Generation == 0 {
			return r.Forward == "unknown"
		}
		if r.Input == "missing" {
			// The input and forward chains share a table.
			return r.Forward == "missing"
		}
		return observedLayer(r.Forward) || r.Forward == "unknown"
	default:
		return false
	}
}

// The operator chain shares the input table. A missing table cannot
// carry a match, and only a matched input permits a positive comparison.
func validDeclaredReading(input, declared string) bool {
	switch input {
	case "matched":
		return declared == "matched" || declared == "mismatch" || declared == "unknown"
	case "mismatch":
		return declared == "mismatch" || declared == "unknown"
	case "missing":
		return declared == "missing"
	default:
		return declared == "unknown"
	}
}

func decodeEnforcement(data []byte, expected [sha256.Size]byte) (enforcementReceipt, error) {
	var r enforcementReceipt
	if len(data) == 0 || len(data) > 512 || sha256.Sum256(data) != expected || json.Unmarshal(data, &r) != nil || !r.valid() {
		return enforcementReceipt{}, ErrFrame
	}
	// Require canonical order and spelling, including zero and unknown values.
	encoded, err := json.Marshal(r)
	if err != nil || !bytes.Equal(data, encoded) {
		return enforcementReceipt{}, ErrFrame
	}
	return r, nil
}

func (r enforcementReceipt) withoutLayers() enforcementReceipt {
	return enforcementReceipt{Schema: r.Schema, Captured: r.Captured, ageFrom: r.ageFrom}
}

func (r enforcementReceipt) status(at int64) string {
	switch {
	case r.ageFrom <= 0 || at < r.Captured || at > maxEnforcementTime:
		return "unknown"
	case at-r.ageFrom >= enforcementAgeMS:
		return "stale"
	case r.Generation == 0:
		return "unknown"
	case r.Input == "matched" && r.Ingress == "matched":
		return "matched"
	case r.Input == "missing" && r.Ingress == "missing":
		return "unavailable"
	default:
		return "degraded"
	}
}

type capturePin struct {
	at, ageFrom int64
	digest      [sha256.Size]byte
}

// EnforcementView adds one read-only structural observation to a View. The
// zero value is ready for use by a single event loop. Discard on scope change.
type EnforcementView struct {
	inspect bool
	view    View
	receipt enforcementReceipt
	lastMS  int64
	latest  map[[sha256.Size]byte]capturePin
}

// Invalidate clears both disclosures but keeps ordering across reconnects.
func (v *EnforcementView) Invalidate() {
	v.inspect = false
	v.view.Invalidate()
	v.receipt = enforcementReceipt{}
}

func (v *EnforcementView) advance(now time.Time) bool {
	if now.Unix() < 0 || now.Unix() > lastSecond || now.UnixMilli() <= 0 || now.UnixMilli() < v.lastMS {
		v.Invalidate()
		return false
	}
	v.lastMS = now.UnixMilli()
	return true
}

// Replace accepts an independently authorized investigation frame. A new
// revision cannot inherit the previous revision's layer details.
func (v *EnforcementView) Replace(data []byte, expected [sha256.Size]byte, scope string, now time.Time) error {
	if !v.advance(now) {
		return ErrFrame
	}
	v.inspect = false
	err := v.view.Replace(data, expected, scope, now)
	if !v.Paused() {
		v.receipt = enforcementReceipt{}
	}
	return err
}

func (v *EnforcementView) selected(s EnforcementSelection) bool {
	if s.EarliestUnixMS <= 0 || s.EarliestUnixMS > v.lastMS {
		return false
	}
	f := v.view.snapshot
	if len(f.Rows) == 0 || s.Scope != f.Scope || s.Revision != v.view.revision {
		return false
	}
	// A newer revision dropped during pause is not the displayed frame.
	if !v.Paused() && s.Revision != f.Revision {
		return false
	}
	r := f.Rows[v.view.index]
	return s.Cluster == r.Cluster && s.Node == r.Node && s.Epoch == r.Epoch
}

// Keep ordering separate from the displayed frame. A revision, reconnect,
// pause or change of focus must not allow an older receipt to take its place.
func (v *EnforcementView) acceptCapture(s EnforcementSelection, r *enforcementReceipt) bool {
	r.ageFrom = min(r.Captured, s.EarliestUnixMS)
	if r.Captured > v.lastMS {
		// Pin the rejection too. An identical retry after the wall clock
		// catches up cannot turn this future capture into a match.
		r.ageFrom = 0
	}
	// Validated identifiers cannot contain NUL. Keep no cleartext node names
	// in the ordering state after invalidation.
	key := sha256.Sum256([]byte(s.Scope + "\x00" + s.Cluster + "\x00" + s.Node + "\x00" + s.Epoch))
	if prior, ok := v.latest[key]; ok {
		if r.Captured < prior.at || r.Captured == prior.at && s.Digest != prior.digest {
			return false
		}
		if r.Captured == prior.at {
			// A retry can only shorten the previously authenticated lifetime.
			r.ageFrom = min(r.ageFrom, prior.ageFrom)
		}
	} else if len(v.latest) >= maxPeers {
		// Never evict a known pin to admit an unsequenced replacement.
		return false
	}
	if v.latest == nil {
		v.latest = make(map[[sha256.Size]byte]capturePin)
	}
	v.latest[key] = capturePin{at: r.Captured, ageFrom: r.ageFrom, digest: s.Digest}
	return true
}

// ReplaceEnforcement accepts only the selected node's authorized receipt.
// On denied reads pass nil or call Invalidate. Validate even during pause,
// without queuing a result or extending the displayed observation's life.
func (v *EnforcementView) ReplaceEnforcement(data []byte, expected EnforcementSelection, now time.Time) error {
	if !v.advance(now) || !v.selected(expected) {
		v.Invalidate()
		return ErrFrame
	}
	r, err := decodeEnforcement(data, expected.Digest)
	if err != nil || expected.IncludeForward != (r.Forward != "") || expected.IncludeDeclared != (r.Declared != "") || !v.acceptCapture(expected, &r) {
		v.Invalidate()
		return ErrFrame
	}
	if !v.Paused() {
		// A future observation must never become current by waiting.
		if r.ageFrom == 0 {
			r = enforcementReceipt{Schema: r.Schema}
		}
		v.receipt = r
		if r.Schema != enforcementDeclaredSchema {
			v.inspect = false
		}
	}
	return nil
}

func (v *EnforcementView) Paused() bool { return v.view.Paused() }

func (v *EnforcementView) Key(key string) {
	if key == "n" && v.receipt.Schema == enforcementDeclaredSchema && !v.Paused() {
		v.inspect = !v.inspect
		return
	}
	if v.inspect {
		switch key {
		case "esc":
			v.inspect = false
			return
		case "p":
			v.inspect = false
		default:
			return
		}
	}
	index, paused := v.view.index, v.Paused()
	v.view.Key(key)
	switch {
	case v.view.index != index || paused && !v.Paused():
		v.receipt = enforcementReceipt{}
	case !paused && v.Paused():
		// Keep only the authorized format and timing for expiry during pause.
		v.receipt = v.receipt.withoutLayers()
	}
}

// Render reassesses freshness on every draw, including resize and pause.
// Use the blank header line so the investigation still fits in 80x24.
func (v *EnforcementView) Render(width, height int, now time.Time) string {
	v.advance(now)
	v.view.firewallKey = !v.Paused() && v.receipt.Schema == enforcementDeclaredSchema
	screen := v.view.Render(width, height, now)
	if width < 80 || height < 24 || len(v.view.snapshot.Rows) == 0 {
		return screen
	}
	r := v.receipt
	status := r.status(v.lastMS)
	current := status != "unknown" && status != "stale"
	line := "Selected nftables structure: " + status
	if r.Schema == enforcementDeclaredSchema {
		if current {
			line = fmt.Sprintf("NFT in %s | ingress %s | forward %s | rules %s | %ds", r.Input, r.Ingress, r.Forward, r.Declared, (v.lastMS-r.ageFrom)/1000)
		} else {
			v.receipt = r.withoutLayers()
			line = "NFT local: " + status + " | forward " + status + " | declared rules " + status
		}
	} else if r.Schema == enforcementForwardSchema {
		// The local result and the forward observation are independent.
		if current {
			line = fmt.Sprintf("NFT local: %s | input %s, ingress %s | forward %s | %ds",
				status, r.Input, r.Ingress, r.Forward, (v.lastMS-r.ageFrom)/1000)
		} else {
			v.receipt = r.withoutLayers()
			line = "NFT local: " + status + " | forward " + status
		}
	} else if current {
		line += fmt.Sprintf(" | input %s, ingress %s | %ds", r.Input, r.Ingress, (v.lastMS-r.ageFrom)/1000)
	}
	if v.inspect && r.Schema == enforcementDeclaredSchema {
		return v.structureDetail(status)
	}
	return strings.Replace(screen, "\n\n", "\n"+line+"\n", 1)
}

// Use only the selected v3 receipt. Never fill gaps from an older
// observation or from the peer's historical action outcome.
func (v *EnforcementView) structureDetail(status string) string {
	node := v.view.snapshot.Rows[v.view.index]
	lines := []string{
		"SYSwarden | Firewall structure | READ ONLY",
		fmt.Sprintf("Node %d of %d", v.view.index+1, len(v.view.snapshot.Rows)),
		"Node: " + node.Node[:min(len(node.Node), 74)],
	}
	if len(node.Node) > 74 {
		lines = append(lines, "  "+node.Node[74:])
	}
	lines = append(lines, "Current enforcement: unverified", "")
	if status == "unknown" || status == "stale" {
		lines = append(lines, "Observation: "+status, "Request a fresh observation before comparing layers.")
	} else {
		r := v.receipt
		lines = append(lines, fmt.Sprintf("Input and ingress: %s | Observation age: %ds", status, (v.lastMS-r.ageFrom)/1000),
			"", "Layer             Result        Scope of check")
		for _, layer := range [][3]string{
			{"Input", r.Input, "Local dynamic block rules"},
			{"Ingress", r.Ingress, "Device ingress rules"},
			{"Forwarding", r.Forward, "Forwarded traffic rules"},
			{"Declared rules", r.Declared, "Operator policy chain"},
		} {
			lines = append(lines, fmt.Sprintf("%-17s %-13s %s", layer[0], layer[1], layer[2]))
		}
		lines = append(lines, "", "Next checks")
		if r.Input == "missing" {
			lines = append(lines, "Input, forwarding and declared rules share the missing table.")
		}
		if r.Ingress == "missing" {
			lines = append(lines, "Check the ingress table and intended network devices.")
		}
		if r.Input != "missing" && r.Forward == "missing" {
			lines = append(lines, "Check the forwarding chain separately from local traffic.")
		}
		if r.Input == "mismatch" || r.Ingress == "mismatch" || r.Forward == "mismatch" || r.Declared == "mismatch" {
			lines = append(lines, "Compare mismatched layers with the approved policy and hook order.")
		}
		if r.Forward == "unknown" || r.Declared == "unknown" {
			lines = append(lines, "Request a fresh observation for each unknown result.")
		}
		if status == "matched" && r.Forward == "matched" && r.Declared == "matched" {
			lines = append(lines, "All four structural checks matched at capture.")
		}
		lines = append(lines, "Verify ownership and shared dependencies before considering a repair.")
	}
	lines = append(lines, "", "Structure cannot confirm a specific ban or packet delivery.", "n / Esc Back   p Pause")
	return strings.Join(lines, "\n")
}
