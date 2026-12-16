package incidentreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// AlertSelection is the independently authorized viewer and incident. A
// trusted delivery channel must also supply the exact digest for this read.
type AlertSelection struct {
	Scope                          string
	Revision                       uint64
	Cluster, Node, Epoch, Incident string
}

type alertFrame struct {
	Schema, Scope                  string
	Revision                       uint64
	At, Until                      int64
	Cluster, Node, Epoch, Incident string
	Lines                          []string
}

var (
	errAlert    = errors.New("alert review unavailable")
	alertLine   = regexp.MustCompile("^[a-zA-Z0-9 ._=/:-]{1,80}$")
	alertID     = regexp.MustCompile("^[a-zA-Z0-9._:-]{1,128}$")
	alertDigest = regexp.MustCompile("^[a-f0-9]{64}$")
)

func alertPin(s string) bool { return alertDigest.MatchString(s) && s != strings.Repeat("0", 64) }

// AlertText exports only the nine authenticated historical lines. The caller
// checks current permission for every read, including retries. The digest
// covers the private JSON bytes, without a trailing newline.
func AlertText(raw []byte, expected [32]byte, selection AlertSelection, now time.Time) (string, error) {
	if len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected {
		return "", errAlert
	}
	var f alertFrame
	at := now.Unix()
	if json.Unmarshal(raw, &f) != nil || f.Schema != "syswarden.alert-review.v1" ||
		!alertPin(f.Scope) || f.Revision == 0 || !alertID.MatchString(f.Cluster) || !alertID.MatchString(f.Node) || !alertID.MatchString(f.Epoch) ||
		(AlertSelection{f.Scope, f.Revision, f.Cluster, f.Node, f.Epoch, f.Incident}) != selection ||
		f.At <= 0 || f.At > at || f.Until <= at || f.Until > 253402300799 || f.Until-f.At > 90 || len(f.Lines) != 9 {
		return "", errAlert
	}
	encoded, err := json.Marshal(f)
	if err != nil || !bytes.Equal(encoded, raw) {
		return "", errAlert
	}
	for _, line := range f.Lines {
		if !alertLine.MatchString(line) {
			return "", errAlert
		}
	}
	id, ok := strings.CutPrefix(f.Incident, "evaluation.")
	if !ok || !alertPin(id) || f.Lines[0] != "Incident: "+id || f.Lines[8] != "Enforcement: unverified" {
		return "", errAlert
	}
	for i, label := range []string{"Event: ", "Decision: "} {
		pin, ok := strings.CutPrefix(f.Lines[i+1], label)
		if !ok || !alertPin(pin) {
			return "", errAlert
		}
	}
	return strings.Join(f.Lines, "\n") + "\n", nil
}
