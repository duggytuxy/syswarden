package v5

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

func exampleIntegrityPage() IntegrityPage {
	return IntegrityPage{
		Schema: IntegrityPageSchema, Scope: strings.Repeat("c", 64), Selection: strings.Repeat("a", 64),
		Revision: 7, At: 1700000000, Until: 1700000060,
		Review: IntegrityReview{
			IncidentSHA256:  "a299420094cf30dc3bae2bbc6ce2c08b63bff36858dce97e164f43e562f06a6b",
			SelectionSHA256: strings.Repeat("a", 64), Sequence: 6, Manager: "unknown",
			Files: 1, Changed: 1, Content: 1, Stale: 2, Supporting: 1, Contradicting: 1, Hypotheses: 1, Unresolved: 2, MissingClaims: 1, MissingSources: 1,
		},
	}
}

func TestIntegrityPagePreservesReview(t *testing.T) {
	const base = "../../incident/testdata/"
	raw, err := os.ReadFile(base + "integrity-page.json")
	sum := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(sum[:]) != "572e0ed27ea623762b7a94d22fd62a344ad15d81e4841c2f4396e90ef5390cd7" {
		t.Fatal("unexpected integrity page example", err)
	}
	page, err := DecodeIntegrityPage(raw)
	if err != nil || page != exampleIntegrityPage() {
		t.Fatal("example lost context", err)
	}
	// The CLI, export and terminal all use the same nine historical lines.
	frame, err := EncodeIntegrityReview(page.Review)
	want, readErr := os.ReadFile(base + "integrity-review.json")
	if err != nil || readErr != nil || !bytes.Equal(frame, want) {
		t.Fatal("original review changed", err, readErr)
	}
	if other, err := DecodeIntegrityPage(frame); err == nil || other != (IntegrityPage{}) {
		t.Fatal("legacy review became a grant-bound page")
	}
}

func TestIntegrityPageBudgetAndOverlaps(t *testing.T) {
	page := exampleIntegrityPage()
	page.At = 253402300709
	page.Until = 253402300799
	page.Revision = math.MaxUint64 - 1
	r := &page.Review
	r.Sequence = math.MaxUint64 - 1
	r.Manager = "rpm"
	r.Files, r.Changed, r.Content, r.Metadata, r.Replaced = 32, 32, 32, 32, 32
	r.Stale, r.Overflow, r.ScanOnly, r.Invalidated, r.Incomplete = 203, 205, 202, 209, 204
	r.Supporting, r.Contradicting, r.Unknown, r.Inconclusive = 60, 60, 8, 64
	r.Hypotheses, r.Unresolved, r.MissingClaims, r.MissingSources = 192, 192, 64, 63
	r.StaleClaims, r.PartialClaims = 92, 92
	raw, err := EncodeIntegrityPage(page)
	if err != nil || len(raw) > 2048 {
		t.Fatal("upper bound unavailable", err)
	}
	if got, err := DecodeIntegrityPage(raw); err != nil || got != page {
		t.Fatal("lost overlapping observations", err)
	}
	// A later match neither clears the window gaps nor justifies attribution.
	r.Changed, r.Content, r.Metadata, r.Replaced = 0, 0, 0, 0
	if got, err := EncodeIntegrityPage(page); err == nil || got != nil {
		t.Fatal("attributed a match")
	}
	r.Manager = "unknown"
	raw, err = EncodeIntegrityPage(page)
	got, decodeErr := DecodeIntegrityPage(raw)
	if err != nil || decodeErr != nil || got != page {
		t.Fatal("later match changed the gaps")
	}
}

func TestIntegrityPageRefusesUnboundFields(t *testing.T) {
	for name, mutate := range map[string]func(*IntegrityPage){
		"schema":           func(p *IntegrityPage) { p.Schema = IntegrityReviewSchema },
		"audience":         func(p *IntegrityPage) { p.Scope = strings.Repeat("0", 64) },
		"uppercase":        func(p *IntegrityPage) { p.Scope = strings.ToUpper(p.Scope) },
		"selection":        func(p *IntegrityPage) { p.Selection = p.Scope },
		"empty":            func(p *IntegrityPage) { p.Revision = 0 },
		"exhausted":        func(p *IntegrityPage) { p.Revision = math.MaxUint64 },
		"negative":         func(p *IntegrityPage) { p.At = math.MinInt64 },
		"instant":          func(p *IntegrityPage) { p.Until = p.At },
		"late":             func(p *IntegrityPage) { p.Until = p.At + 91 },
		"year":             func(p *IntegrityPage) { p.At = 253402300799; p.Until = p.At + 1 },
		"clock":            func(p *IntegrityPage) { p.Until = math.MaxInt64 },
		"foreign":          func(p *IntegrityPage) { p.Review.Manager = "other" },
		"unknown":          func(p *IntegrityPage) { p.Review.IncidentSHA256 = "" },
		"overlap":          func(p *IntegrityPage) { p.Review.Missing = 1 },
		"negative signals": func(p *IntegrityPage) { p.Review.Overflow = -1 },
		"signal budget":    func(p *IntegrityPage) { p.Review.Stale = MaxJournalScanFrames },
		"link budget":      func(p *IntegrityPage) { p.Review.Unresolved = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			page := exampleIntegrityPage()
			mutate(&page)
			if raw, err := EncodeIntegrityPage(page); err == nil || raw != nil {
				t.Fatal("encoded rejected input")
			}
			raw, err := json.Marshal(page)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := DecodeIntegrityPage(raw); err == nil || got != (IntegrityPage{}) {
				t.Fatal("decoded rejected input")
			}
		})
	}
}

func TestIntegrityPageExactInput(t *testing.T) {
	raw, err := EncodeIntegrityPage(exampleIntegrityPage())
	if err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{
		nil, bytes.Repeat([]byte(" "), 2049), raw[:len(raw)-1], append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`"At":`), []byte(`"At":1,"At":`), 1),
		bytes.Replace(raw, []byte(`"Manager":`), []byte(`"Manager":"deb","Manager":`), 1),
		bytes.Replace(raw, []byte(`"Scope":`), []byte(`"scope":`), 1),
		bytes.Replace(raw, []byte(`"Review":{`), []byte(`"Review":{"Path":"test",`), 1),
		bytes.Replace(raw, []byte(`"Overflow":0,`), nil, 1),
		bytes.Replace(raw, []byte(`"Metadata":0`), []byte(`"Metadata":null`), 1),
		bytes.Replace(raw, []byte("unknown"), []byte(`u\u006eknown`), 1),
	} {
		if got, err := DecodeIntegrityPage(wire); err == nil || got != (IntegrityPage{}) {
			t.Fatal("noncanonical input released data")
		}
	}
}
