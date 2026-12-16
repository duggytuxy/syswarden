package v5

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestIntegrityReviewWireLimits(t *testing.T) {
	r := IntegrityReview{
		IncidentSHA256: strings.Repeat("c", 64), SelectionSHA256: strings.Repeat("d", 64), Sequence: math.MaxUint64 - 1, Manager: "unknown",
		Files: 32, Changed: 32, Content: 32, Replaced: 32, Metadata: 32,
		Stale: 203, Overflow: 207, Invalidated: 204, ScanOnly: 205, Incomplete: 204,
		Supporting: 50, Contradicting: 50, Inconclusive: 50, Unknown: 6, MissingClaims: 100, MissingSources: 63, Unresolved: 156,
		Hypotheses: 156, StaleClaims: 100, PartialClaims: 50,
	}
	wire, err := EncodeIntegrityReview(r)
	var frame struct {
		Schema string
		Lines  []string
	}
	if err != nil || len(wire) > MaxIntegrityReviewBytes || json.Unmarshal(wire, &frame) != nil || frame.Schema != IntegrityReviewSchema || len(frame.Lines) != 9 {
		t.Fatal("maximal frame could not be decoded", err)
	}
	for _, line := range frame.Lines {
		if len(line) == 0 || len(line) > 96 {
			t.Fatal("line outside the consumer budget")
		}
	}
	for _, edit := range []func(*IntegrityReview){
		func(x *IntegrityReview) { x.IncidentSHA256 = strings.Repeat("0", 64) },
		func(x *IntegrityReview) { x.SelectionSHA256 = "bad" },
		func(x *IntegrityReview) { x.Files++ },
		func(x *IntegrityReview) { x.Sequence = 0 },
		func(x *IntegrityReview) { x.Sequence = math.MaxUint64 },
		func(x *IntegrityReview) { x.Changed = -1 },
		func(x *IntegrityReview) { x.Missing++ },
		func(x *IntegrityReview) { x.Content, x.Replaced, x.Metadata = 0, 0, 0 },
		func(x *IntegrityReview) { x.Manager = "other" },
		func(x *IntegrityReview) { x.Incomplete++ },
		func(x *IntegrityReview) { x.MissingClaims++ },
		func(x *IntegrityReview) { x.MissingSources++ },
		func(x *IntegrityReview) { x.Contradicting = math.MaxInt },
		func(x *IntegrityReview) { x.PartialClaims++ },
		func(x *IntegrityReview) { x.Hypotheses++ },
		func(x *IntegrityReview) { x.Unresolved++ },
	} {
		bad := r
		edit(&bad)
		if data, err := EncodeIntegrityReview(bad); err == nil || data != nil {
			t.Fatal("invalid review disclosed data")
		}
	}
	r.Changed, r.Content, r.Replaced, r.Metadata = 0, 0, 0, 0
	if data, err := EncodeIntegrityReview(r); err != nil || !bytes.Contains(data, []byte("comparison match")) || !bytes.Contains(data, []byte("overflow=207")) {
		t.Fatal("successful comparison lost the preceding gap")
	}
	r.Manager = "deb"
	if data, err := EncodeIntegrityReview(r); err == nil || data != nil {
		t.Fatal("a match gained package attribution")
	}
}
