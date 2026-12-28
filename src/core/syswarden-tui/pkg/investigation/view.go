// Package investigation renders an inactive read-only v5 node investigation.
// It has no transport, policy client, terminal side effects or action keys.
package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxPeers   = 512
	maxBytes   = 1 << 20
	maxAge     = 90
	lastSecond = 253402300799
)

var (
	ErrFrame = errors.New("investigation snapshot unavailable")
	id       = regexp.MustCompile("^[A-Za-z0-9._:-]{1,128}$")
	digest   = regexp.MustCompile("^[a-f0-9]{64}$")
)

// This closed, private wire representation follows the core projection.
// Unknown fields, duplicate names and alternate encodings fail exact replay.
type frame struct {
	Schema   string
	Scope    string
	Revision uint64
	At       int64
	Rows     rows
}
type rows []row

func (rr *rows) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return ErrFrame
	}
	out := make(rows, 0)
	for dec.More() {
		if len(out) == maxPeers {
			return ErrFrame
		}
		var x row
		if dec.Decode(&x) != nil {
			return ErrFrame
		}
		out = append(out, x)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim(']') {
		return ErrFrame
	}
	*rr = out
	return nil
}

type row struct {
	Cluster, Reason                          string
	Collected                                int64
	Node, Epoch, Report, Reachability, Clock string
	Cached                                   bool
	Until                                    int64
	Incident, Action, Attempt, History, Head string
	EffectUntil                              int64
}

func pin(s string) bool { return digest.MatchString(s) && s != strings.Repeat("0", 64) }

func (r row) valid(at int64) bool {
	if !id.MatchString(r.Cluster) || !id.MatchString(r.Node) || !id.MatchString(r.Epoch) || r.EffectUntil < 0 || r.EffectUntil > lastSecond {
		return false
	}
	if r.Collected < 0 || r.Collected > at {
		return false
	}
	switch r.Report {
	case "present":
		if r.Collected == 0 || r.Reason != "" || r.Reachability != "reachable" && r.Clock != "unknown" || r.Cached || r.Until <= at || r.Until > at+maxAge || r.Until > lastSecond ||
			!slices.Contains([]string{"reachable", "unreachable", "unknown"}, r.Reachability) ||
			!slices.Contains([]string{"synchronized", "unsynchronized", "unknown"}, r.Clock) {
			return false
		}
	case "stale", "unavailable", "rejected":
		if (r.Report == "stale") != (r.Collected > 0) || !slices.Contains([]string{"selection_changed", "missing_report", "replay", "report_rejected", "busy", "timeout", "disconnected", "report_expired"}, r.Reason) {
			return false
		}
		if r.Until != 0 || r.Reachability != "unknown" || r.Clock != "unknown" || r.Cached && r.Report != "stale" {
			return false
		}
	default:
		return false
	}
	if r.History == "" {
		return r.Incident == "" && r.Action == "" && r.Attempt == "" && r.Head == "" && r.EffectUntil == 0
	}
	return pin(r.Head) && id.MatchString(r.Incident) && id.MatchString(r.Action) && id.MatchString(r.Attempt) &&
		slices.Contains([]string{"pending", "applied", "verified", "partial", "failed", "expired", "rolled_back"}, r.History)
}

// View is owned by a single event loop. Discard it on logout, revocation
// or a scope change. Retain the high-water mark across access failures.
type View struct {
	firewallKey    bool
	frameSHA256    [sha256.Size]byte
	block          blockFrame
	showBlock      bool
	snapshot       frame
	index          int
	detail, paused bool
	scope          string
	revision       uint64
	last, assessed int64
	lastNanos      int
	proof          responseProof
	response       responseFrame
	showEvidence   bool
	alert          alertFrame
	showAlert      bool
}

func (v *View) clearAttachments() {
	v.clearBlock()
	v.clearEvidence()
	v.clearAlert()
}

func (v *View) clear() {
	v.clearAttachments()
	v.snapshot = frame{}
	v.frameSHA256 = [sha256.Size]byte{}
	v.index = 0
	v.detail = false
	v.paused = false
}

// Invalidate immediately on authority, connection or session loss.
func (v *View) Invalidate() { v.clear() }

// Replace requires the current viewer's independently authenticated scope
// and digest, obtained with a fresh authorization check for this delivery.
// An invalid update also clears the displayed snapshot when paused.
func (v *View) Replace(data []byte, expected [32]byte, scope string, now time.Time) error {
	v.clearAttachments()
	var f frame
	at := now.Unix()
	if !v.advance(now) || len(data) == 0 || len(data) > maxBytes || !pin(scope) || v.scope != "" && scope != v.scope ||
		sha256.Sum256(data) != expected || json.Unmarshal(data, &f) != nil ||
		f.Schema != "syswarden.investigation.v1" || f.Scope != scope || f.At <= 0 || f.At > at ||
		at-f.At >= maxAge || f.At < v.assessed || f.Revision <= v.revision || f.Rows == nil || len(f.Rows) > maxPeers {
		v.clear()
		return ErrFrame
	}
	encoded, err := json.Marshal(f)
	if err != nil || !bytes.Equal(encoded, data) {
		v.clear()
		return ErrFrame
	}
	seen := make(map[string]bool, len(f.Rows))
	next := -1
	for i, r := range f.Rows {
		if i > 0 && r.Cluster != f.Rows[0].Cluster || seen[r.Node] || !r.valid(f.At) {
			v.clear()
			return ErrFrame
		}
		seen[r.Node] = true
		if len(v.snapshot.Rows) > 0 {
			old := v.snapshot.Rows[v.index]
			if old.Cluster == r.Cluster && old.Node == r.Node && old.Epoch == r.Epoch {
				next = i
				if old.Incident != r.Incident || old.Action != r.Action || old.Attempt != r.Attempt {
					v.detail = false
				}
			}
		}
	}
	v.scope, v.revision, v.assessed = scope, f.Revision, f.At
	// Pause affects rendering only. Drop incoming frames while retaining
	// authorization and freshness checks. Never retain a removed selection.
	if v.paused {
		if len(v.snapshot.Rows) != len(f.Rows) {
			v.clear()
			return nil
		}
		for i, old := range v.snapshot.Rows {
			r := f.Rows[i]
			if old.Cluster != r.Cluster || old.Node != r.Node || old.Epoch != r.Epoch ||
				old.Incident != r.Incident || old.Action != r.Action || old.Attempt != r.Attempt {
				v.clear()
				return nil
			}
		}
		return nil
	}
	v.snapshot = f
	v.frameSHA256 = expected
	if next < 0 {
		v.index = 0
		v.detail = false
	} else {
		v.index = next
	}
	return nil
}

func (v *View) Paused() bool { return v.paused }
func (v *View) Key(key string) {
	if len(v.snapshot.Rows) == 0 {
		return
	}
	switch key {
	case "j", "down":
		if !v.detail && v.index+1 < len(v.snapshot.Rows) {
			v.index++
		}
	case "k", "up":
		if !v.detail && v.index > 0 {
			v.index--
		}
	case "enter":
		v.detail = true
	case "esc":
		v.clearAttachments()
		v.detail = false
	case "b":
		if v.detail && v.block.Until > 0 {
			v.showEvidence, v.showAlert = false, false
			v.showBlock = !v.showBlock
		}
	case "e":
		if v.detail && v.evidenceUntil() > 0 {
			v.showAlert = false
			v.showBlock = false
			v.showEvidence = !v.showEvidence
		}
	case "a":
		if v.detail && v.alert.Until > 0 {
			v.showEvidence = false
			v.showBlock = false
			v.showAlert = !v.showAlert
		}
	case "p":
		v.clearAttachments()
		v.paused = !v.paused
		if v.paused {
			for i, r := range v.snapshot.Rows {
				if r.Report == "present" {
					v.snapshot.Rows[i] = effective(r, v.last, true)
				}
			}
		}
	}
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func effective(r row, at int64, paused bool) row {
	if r.Report == "present" && (paused || at >= r.Until) {
		r.Report = "stale"
		r.Reason = "report_expired"
		if paused {
			r.Reason = "paused"
		}
		r.Reachability = "unknown"
		r.Clock = "unknown"
	}
	if r.Cached {
		r.Report = "stale/cache"
	}
	return r
}

// Deadlines use whole seconds, but a clock reversal inside a second can
// also move the display behind a verifier observation. Keep both parts.
func (v *View) advance(now time.Time) bool {
	at := now.Unix()
	if at < v.last || at == v.last && now.Nanosecond() < v.lastNanos {
		v.clear()
		return false
	}
	v.last, v.lastNanos = at, now.Nanosecond()
	if at > lastSecond {
		v.clear()
		return false
	}
	if v.block.Until > 0 && at >= v.block.Until {
		v.clearBlock()
	}
	if until := v.evidenceUntil(); until > 0 && (at >= until || at-v.snapshot.At >= maxAge) {
		v.clearEvidence()
	}
	if v.alert.Until > 0 && (at >= v.alert.Until || at-v.snapshot.At >= maxAge) {
		v.clearAlert()
	}
	return true
}

func effectDeadline(until, at int64) string {
	if until == 0 {
		return "Effect deadline: not applicable"
	}
	stamp := time.Unix(until, 0).UTC().Format(time.RFC3339)
	if at >= until {
		return "Deadline elapsed, check cleanup: " + stamp
	}
	return fmt.Sprintf("Effect deadline: %s | %ds to deadline", stamp, until-at)
}

// Render receives trusted time on every frame, including paused frames. The
// caller handles authorization and terminal lifecycle. All output is ASCII.
func (v *View) Render(width, height int, now time.Time) string {
	at := now.Unix()
	v.advance(now)
	if width < 80 || height < 24 {
		if width < 3 || height < 1 {
			return ""
		}
		return shorten("Resize to 80x24", width)
	}
	if v.snapshot.Revision == 0 {
		return "SYSwarden | Read only | Snapshot unavailable"
	}
	state := "READ ONLY"
	if v.paused {
		state += " | PAUSED"
	}
	lines := []string{fmt.Sprintf("SYSwarden | Investigation | %s | Nodes %d", state, len(v.snapshot.Rows))}
	// Reserve the last row for shortcuts even when all four identifiers
	// wrap and the private attachment includes the outcome time.
	if !v.showBlock || v.block.RecordedAt == "" || height > 24 {
		lines = append(lines, "")
	}
	caution := "History is not proof of current protection."
	var expiryAdvice string
	if len(v.snapshot.Rows) == 0 {
		lines = append(lines, "No authorized nodes in this selection.")
	} else if v.detail {
		r := effective(v.snapshot.Rows[v.index], at, v.paused)
		lines = append(lines, fmt.Sprintf("Node %d of %d", v.index+1, len(v.snapshot.Rows)))
		field := func(label, s string) {
			if s == "" {
				s = "unavailable"
			}
			lines = append(lines, label+s[:min(len(s), width-len(label))])
			if len(s) > width-len(label) {
				lines = append(lines, "  "+s[width-len(label):])
			}
		}
		field("Cluster: ", r.Cluster)
		field("Node: ", r.Node)
		field("Epoch: ", r.Epoch)
		lines = append(lines, "Report: "+r.Report+" | Link: "+r.Reachability+" | Clock: "+r.Clock, "HA role: unknown | Current enforcement: unverified")
		collected := "unknown"
		if r.Collected > 0 {
			collected = time.Unix(r.Collected, 0).UTC().Format(time.RFC3339)
		}
		lines = append(lines, "Collected: "+collected+"  "+r.Reason)
		switch {
		case v.showBlock:
			// Both stamps have whole-second precision. Neither contact nor
			// projection refreshes the independent verifier observation.
			lines = append(lines, fmt.Sprintf("Node report age: %ds | Review snapshot age: %ds", at-r.Collected, at-v.block.At))
			lines = append(lines, v.block.lines(now, r.EffectUntil)...)
			field("Policy reason: ", v.block.Reason)
			expiryAdvice = v.block.expiryAdvice()
			if r.EffectUntil > 0 && at >= r.EffectUntil {
				// The attachment requires a measurement at or after this deadline.
				caution = "Absent at or after the attempt deadline. Other owners may still block this IP."
				if v.block.State == "effective" {
					caution = "Active at or after the attempt deadline. Check ownership and any renewal."
				}
			}
		case v.showAlert:
			lines = append(lines, v.alert.Lines...)
		case v.showEvidence && v.response.Until > 0:
			lines = append(lines, v.response.Lines...)
		case v.showEvidence:
			field("Incident: ", r.Incident)
			lines = append(lines, v.proof.panel(at, v.snapshot.At)...)
		default:
			field("Incident: ", r.Incident)
			field("Action: ", r.Action)
			field("Attempt: ", r.Attempt)
			field("History: ", r.History)
			field("Record: ", r.Head)
			if r.EffectUntil > 0 {
				lines = append(lines, effectDeadline(r.EffectUntil, at))
			}
		}
	} else {
		lines = append(lines, "  Node                  Report       Link         Clock           History")
		count := min(height-6, len(v.snapshot.Rows))
		first := max(0, v.index-count+1)
		for i := first; i < first+count; i++ {
			r := effective(v.snapshot.Rows[i], at, v.paused)
			mark := " "
			if i == v.index {
				mark = ">"
			}
			if r.History == "" {
				r.History = "unknown"
			}
			lines = append(lines, fmt.Sprintf("%s %-21s %-12s %-12s %-15s %s", mark, shorten(r.Node, 21), r.Report, r.Reachability, r.Clock, r.History))
		}
	}
	keys := "j/k Move   Enter Details   Esc Back   p Pause/resume"
	if v.detail {
		keys = "Esc Back   p Pause/resume"
		if v.evidenceUntil() > 0 {
			keys += "   e Toggle evidence"
		}
		if v.alert.Until > 0 {
			keys += "   a Toggle alert"
		}
		if v.block.Until > 0 {
			keys += "   b Block"
		}
	}
	if v.firewallKey {
		keys += "   n Firewall"
	}
	lines = append(lines, expiryAdvice, caution, keys)
	return strings.Join(lines, "\n")
}
