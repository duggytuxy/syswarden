package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"regexp"
)

var integrityLine = regexp.MustCompile(`^[a-zA-Z0-9 ._=/:-]{1,96}$`)

// IntegrityLines returns the complete review in the order selected by core.
// The caller must independently authorize this read and supply the trusted
// digest of the exact frame. The adapter does not interpret the observations.
func IntegrityLines(raw []byte, expected [32]byte) ([]string, error) {
	if len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected {
		return nil, ErrFrame
	}
	var frame struct {
		Schema string   `json:"schema"`
		Lines  []string `json:"lines"`
	}
	if json.Unmarshal(raw, &frame) != nil || frame.Schema != "syswarden.integrity-review.v1" || len(frame.Lines) != 9 {
		return nil, ErrFrame
	}
	for _, line := range frame.Lines {
		if !integrityLine.MatchString(line) {
			return nil, ErrFrame
		}
	}
	encoded, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(encoded, raw) {
		return nil, ErrFrame
	}
	return frame.Lines, nil
}
