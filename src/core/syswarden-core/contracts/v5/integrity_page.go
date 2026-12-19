package v5

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
)

const (
	IntegrityPageSchema     = "syswarden.integrity-page.v1"
	MaxIntegrityPageBytes   = 2048
	MaxIntegrityPageSeconds = 90
)

var ErrIntegrityPage = errors.New("invalid private integrity page")

// IntegrityPage carries the typed input of an existing nine-line review.
// It does not carry the proof, grant, journal, operator identity or file paths.
// Scope is the independently authorized audience commitment. At and Until
// bound display in Unix seconds, not the age of the historical comparison.
type IntegrityPage struct {
	Schema, Scope, Selection string
	Revision                 uint64
	At, Until                int64
	Review                   IntegrityReview
}

// EncodeIntegrityPage checks representation only. The authorized publisher
// must bind the review to the signed comparison and check revocation.
func EncodeIntegrityPage(p IntegrityPage) ([]byte, error) {
	if p.Schema != IntegrityPageSchema || !digest(p.Scope) || p.Scope == strings.Repeat("0", 64) ||
		p.Revision == 0 || p.Revision == math.MaxUint64 || p.At <= 0 ||
		p.Until <= p.At || p.Until > 253402300799 || p.Until-p.At > MaxIntegrityPageSeconds ||
		p.Selection != p.Review.SelectionSHA256 || !p.Review.valid() {
		return nil, ErrIntegrityPage
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > MaxIntegrityPageBytes {
		return nil, ErrIntegrityPage
	}
	return raw, nil
}

// DecodeIntegrityPage rejects aliases, duplicate fields and noncanonical
// bytes at every depth. It does not grant access or verify the sender.
func DecodeIntegrityPage(raw []byte) (IntegrityPage, error) {
	var p IntegrityPage
	if len(raw) == 0 || len(raw) > MaxIntegrityPageBytes || json.Unmarshal(raw, &p) != nil {
		return IntegrityPage{}, ErrIntegrityPage
	}
	exact, err := EncodeIntegrityPage(p)
	if err != nil || !bytes.Equal(raw, exact) {
		return IntegrityPage{}, ErrIntegrityPage
	}
	return p, nil
}
