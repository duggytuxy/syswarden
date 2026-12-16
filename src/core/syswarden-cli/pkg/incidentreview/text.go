// Package incidentreview renders private integrity review frames as plain text.
package incidentreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

var errFrame = errors.New("integrity review unavailable")
var integrityLine = regexp.MustCompile(`^[a-zA-Z0-9 ._=/:-]{1,96}$`)

// Text returns the complete review, including the final newline.
// The caller must independently authorize this read and supply the trusted
// digest of the exact frame. The adapter does not interpret the observations.
func Text(raw []byte, expected [32]byte) (string, error) {
	if len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected {
		return "", errFrame
	}
	var frame struct {
		Schema string   `json:"schema"`
		Lines  []string `json:"lines"`
	}
	if json.Unmarshal(raw, &frame) != nil || frame.Schema != "syswarden.integrity-review.v1" || len(frame.Lines) != 9 {
		return "", errFrame
	}
	for _, line := range frame.Lines {
		if !integrityLine.MatchString(line) {
			return "", errFrame
		}
	}
	encoded, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(encoded, raw) {
		return "", errFrame
	}
	return strings.Join(frame.Lines, "\n") + "\n", nil
}
