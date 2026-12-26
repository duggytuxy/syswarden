package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

var alertLine = regexp.MustCompile(`^[a-zA-Z0-9 ._=/:-]{1,80}$`)

// Keep the core's presentation intact. Only the authenticated selection,
// time bounds and inert display format are checked here.
type alertFrame struct {
	Schema, Scope                  string
	Revision                       uint64
	At, Until                      int64
	Cluster, Node, Epoch, Incident string
	Lines                          []string
}

func (a alertFrame) valid(f frame, r row, at int64) bool {
	if a.Schema != "syswarden.alert-review.v1" || a.Scope != f.Scope || a.Revision != f.Revision ||
		a.Cluster != r.Cluster || a.Node != r.Node || a.Epoch != r.Epoch ||
		r.Incident != "" && a.Incident != r.Incident ||
		a.At < f.At || a.At > at || at-f.At >= maxAge ||
		a.Until <= at || a.Until > a.At+maxAge || a.Until > lastSecond || len(a.Lines) != 9 {
		return false
	}
	for _, line := range a.Lines {
		if !alertLine.MatchString(line) {
			return false
		}
	}
	incident, ok := strings.CutPrefix(a.Incident, "evaluation.")
	if !ok || !pin(incident) || a.Lines[0] != "Incident: "+incident || a.Lines[8] != "Enforcement: unverified" {
		return false
	}
	for i, label := range []string{"Event: ", "Decision: "} {
		value, ok := strings.CutPrefix(a.Lines[i+1], label)
		if !ok || !pin(value) {
			return false
		}
	}
	return true
}

func (v *View) clearAlert() {
	v.alert = alertFrame{}
	v.showAlert = false
}

// AttachAlert requires an independently authorized digest for this delivery.
// The alert is historical and cannot extend the investigation lifetime or
// establish current protection. A failed attachment discards the old alert.
func (v *View) AttachAlert(raw []byte, expected [32]byte, now time.Time) error {
	v.clearAlert()
	at := now.Unix()
	v.advance(now)
	f := v.snapshot
	var a alertFrame
	if !v.detail || v.paused || f.Revision != v.revision || len(f.Rows) == 0 ||
		len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		json.Unmarshal(raw, &a) != nil || !a.valid(f, f.Rows[v.index], at) {
		return ErrFrame
	}
	encoded, err := json.Marshal(a)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrFrame
	}
	v.alert = a
	return nil
}
