package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"
)

// Keep this closed wire shape in step with contracts/v5. The terminal has
// no dependency on the core module or its journal and verifier packages.
type integrityFrame struct {
	Schema, Scope, Selection string
	Revision                 uint64
	At, Until                int64
	Review                   integrityReview
}

type integrityReview struct {
	IncidentSHA256, SelectionSHA256                      string
	Sequence                                             uint64
	Manager                                              string
	Files, Changed, Missing, Replaced, Content, Metadata int
	Stale, Overflow, Invalidated, ScanOnly, Incomplete   int
	Supporting, Contradicting, Inconclusive, Unknown     int
	Hypotheses, StaleClaims, PartialClaims               int
	Unresolved, MissingClaims, MissingSources            int
}

func (r integrityReview) valid() bool {
	if !triageDigest(r.IncidentSHA256) || !triageDigest(r.SelectionSHA256) ||
		r.Sequence == 0 || r.Sequence == math.MaxUint64 || !slices.Contains([]string{"unknown", "deb", "rpm", "apk"}, r.Manager) ||
		r.Files < 1 || r.Files > 32 || r.Changed < 0 || r.Changed > r.Files ||
		(r.Changed == 0 && r.Manager != "unknown") || r.Missing < 0 || r.Missing > r.Changed {
		return false
	}
	// Replacement, content and metadata can overlap on a present file.
	for _, n := range []int{r.Replaced, r.Content, r.Metadata} {
		if n < 0 || n > r.Changed-r.Missing {
			return false
		}
	}
	if r.Missing+r.Replaced+r.Content+r.Metadata < r.Changed {
		return false
	}
	// One of the 1,024 journal frames is the comparison itself. Bound each
	// contribution before adding it, even for an authenticated delivery.
	remaining := 1024 - 1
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

func decodeIntegrityPage(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) (integrityFrame, error) {
	var f integrityFrame
	if len(raw) == 0 || len(raw) > MaxIntegrityPageBytes || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		!triageDigest(scope) || !triageDigest(selection) || revision == 0 || revision == math.MaxUint64 ||
		json.Unmarshal(raw, &f) != nil || f.Schema != "syswarden.integrity-page.v1" ||
		f.Scope != scope || f.Selection != selection || f.Review.SelectionSHA256 != selection || f.Revision != revision ||
		f.At <= 0 || f.At > now.Unix() || now.Unix() >= f.Until || f.Until > lastSecond || f.Until-f.At > maxAge ||
		!f.Review.valid() {
		return integrityFrame{}, ErrFrame
	}
	encoded, err := json.Marshal(f)
	if err != nil || !bytes.Equal(raw, encoded) {
		return integrityFrame{}, ErrFrame
	}
	return f, nil
}

// Match the nine logical lines of v5.EncodeIntegrityReview for both readers.
func (r integrityReview) lines() [9]string {
	result := "match"
	if r.Changed != 0 {
		result = "drift"
	}
	return [9]string{
		"Incident " + r.IncidentSHA256,
		"Selection " + r.SelectionSHA256,
		fmt.Sprintf("Sequence %d / comparison %s / package association %s", r.Sequence, result, r.Manager),
		fmt.Sprintf("Files %d / changed %d / missing %d / replaced %d", r.Files, r.Changed, r.Missing, r.Replaced),
		fmt.Sprintf("Content changes %d / metadata changes %d", r.Content, r.Metadata),
		fmt.Sprintf("Window signals stale=%d overflow=%d invalidated=%d scan-only=%d incomplete=%d", r.Stale, r.Overflow, r.Invalidated, r.ScanOnly, r.Incomplete),
		fmt.Sprintf("Claims supporting=%d contradicting=%d inconclusive=%d unknown=%d stale=%d partial=%d", r.Supporting, r.Contradicting, r.Inconclusive, r.Unknown, r.StaleClaims, r.PartialClaims),
		fmt.Sprintf("Unresolved links %d / missing claims %d / missing sources %d", r.Unresolved, r.MissingClaims, r.MissingSources),
		fmt.Sprintf("Historical only / clock unknown / quality degraded / no enforcement verdict / hypotheses=%d", r.Hypotheses),
	}
}
