package v5

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	IntegrityReviewSchema   = "syswarden.integrity-review.v1"
	MaxIntegrityReviewBytes = 2048
)

// IntegrityReview is a single historical comparison and its incident context.
// These are derived counts. File paths and free-form claims are never fields
// of the wire format. Multiple change categories may apply to the same file.
type IntegrityReview struct {
	IncidentSHA256, SelectionSHA256                      string
	Sequence                                             uint64
	Manager                                              string
	Files, Changed, Missing, Replaced, Content, Metadata int
	Stale, Overflow, Invalidated, ScanOnly, Incomplete   int
	Supporting, Contradicting, Inconclusive, Unknown     int
	Hypotheses, StaleClaims, PartialClaims               int
	Unresolved, MissingClaims, MissingSources            int
}

var ErrIntegrityReview = errors.New("invalid historical integrity review")

func (r IntegrityReview) valid() bool {
	for _, d := range []string{r.IncidentSHA256, r.SelectionSHA256} {
		if !digest(d) || d == strings.Repeat("0", 64) {
			return false
		}
	}
	if r.Sequence == 0 || r.Sequence == math.MaxUint64 || !member("unknown", "deb", "rpm", "apk")(r.Manager) ||
		r.Files < 1 || r.Files > 32 || r.Changed < 0 || r.Changed > r.Files ||
		(r.Changed == 0 && r.Manager != "unknown") || r.Missing < 0 || r.Missing > r.Changed {
		return false
	}
	for _, n := range []int{r.Replaced, r.Content, r.Metadata} {
		if n < 0 || n > r.Changed-r.Missing {
			return false
		}
	}
	if r.Missing+r.Replaced+r.Content+r.Metadata < r.Changed {
		return false
	}
	remaining := MaxJournalScanFrames - 1
	for _, n := range []int{r.Stale, r.Overflow, r.Invalidated, r.ScanOnly, r.Incomplete} {
		if n < 0 || n > remaining {
			return false
		}
		remaining -= n
	}
	links := 0
	for _, n := range []int{r.Supporting, r.Contradicting, r.Inconclusive, r.Unknown} {
		if n < 0 || n > 256-links {
			return false
		}
		links += n
	}
	return r.Hypotheses >= 0 && r.Hypotheses <= links && r.StaleClaims >= 0 && r.StaleClaims <= links-r.Unknown &&
		r.PartialClaims >= 0 && r.PartialClaims <= links-r.Unknown-r.StaleClaims &&
		links > 0 && r.MissingClaims >= 0 && r.MissingClaims <= 256-links &&
		r.Unresolved >= 0 && r.Unresolved <= links && r.MissingSources >= 0 && r.MissingSources < 64
}

// EncodeIntegrityReview checks the representation only. The caller must
// establish authorization, exact history and all input bindings separately.
// Integrity producers report unknown clock quality even on a complete scan.
func EncodeIntegrityReview(r IntegrityReview) ([]byte, error) {
	if !r.valid() {
		return nil, ErrIntegrityReview
	}
	result := "match"
	if r.Changed != 0 {
		result = "drift"
	}
	return json.Marshal(struct {
		Schema string    `json:"schema"`
		Lines  [9]string `json:"lines"`
	}{IntegrityReviewSchema, [9]string{
		"Incident " + r.IncidentSHA256,
		"Selection " + r.SelectionSHA256,
		fmt.Sprintf("Sequence %d / comparison %s / package association %s", r.Sequence, result, r.Manager),
		fmt.Sprintf("Files %d / changed %d / missing %d / replaced %d", r.Files, r.Changed, r.Missing, r.Replaced),
		fmt.Sprintf("Content changes %d / metadata changes %d", r.Content, r.Metadata),
		fmt.Sprintf("Window signals stale=%d overflow=%d invalidated=%d scan-only=%d incomplete=%d", r.Stale, r.Overflow, r.Invalidated, r.ScanOnly, r.Incomplete),
		fmt.Sprintf("Claims supporting=%d contradicting=%d inconclusive=%d unknown=%d stale=%d partial=%d", r.Supporting, r.Contradicting, r.Inconclusive, r.Unknown, r.StaleClaims, r.PartialClaims),
		fmt.Sprintf("Unresolved links %d / missing claims %d / missing sources %d", r.Unresolved, r.MissingClaims, r.MissingSources),
		fmt.Sprintf("Historical only / clock unknown / quality degraded / no enforcement verdict / hypotheses=%d", r.Hypotheses),
	}})
}
