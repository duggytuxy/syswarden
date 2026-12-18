package investigation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func integrityBytes(t testing.TB, f integrityFrame) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Exercise the same overlapping changes and count boundaries as the core
// contract, with a full 90-second delivery and the last usable revision.
func fullIntegrityFrame() integrityFrame {
	selection := strings.Repeat("a", 64)
	return integrityFrame{
		Schema: "syswarden.integrity-page.v1", Scope: strings.Repeat("c", 64), Selection: selection,
		At: 1700000000, Until: 1700000090, Revision: math.MaxUint64 - 1,
		Review: integrityReview{
			IncidentSHA256: strings.Repeat("b", 64), SelectionSHA256: selection, Sequence: math.MaxUint64 - 1,
			Manager: "unknown", Files: 32, Changed: 32, Replaced: 32, Content: 32, Metadata: 32,
			Stale: 203, Overflow: 207, Invalidated: 204, ScanOnly: 205, Incomplete: 204,
			Supporting: 50, Contradicting: 50, Inconclusive: 50, Unknown: 6, MissingClaims: 100,
			MissingSources: 63, Unresolved: 156, Hypotheses: 156, StaleClaims: 100, PartialClaims: 50,
		},
	}
}

func TestIntegrityPageTextGolden(t *testing.T) {
	const dir = "../../../syswarden-core/incident/testdata/"
	raw, err := os.ReadFile(dir + "integrity-page.json")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString("572e0ed27ea623762b7a94d22fd62a344ad15d81e4841c2f4396e90ef5390cd7")
	if err != nil || len(digest) != sha256.Size {
		t.Fatal("invalid fixture digest")
	}
	scope, selection := strings.Repeat("c", 64), strings.Repeat("a", 64)
	now := time.Unix(1700000000, 0)
	want, err := os.ReadFile(dir + "integrity-review.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := IntegrityPageText(raw, [32]byte(digest), scope, selection, 7, now, false)
	if err != nil || got != string(want) || strings.Count(got, "\n") != 9 || !strings.HasSuffix(got, "\n") {
		t.Fatal("standalone page differs from the shared core and CLI review")
	}
	if got, err := IntegrityPageText(raw, [32]byte(digest), scope, selection, 7, now, true); got != "" || err != ErrFrame {
		t.Fatal("layer filter accepted on a file comparison")
	}
	// The second shared example contains a missing file and a scan-only gap.
	var f integrityFrame
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f.Selection = strings.Repeat("b", 64)
	f.Review.SelectionSHA256 = f.Selection
	f.Review.Sequence, f.Review.Missing, f.Review.Content, f.Review.ScanOnly = 7, 1, 0, 1
	raw = integrityBytes(t, f)
	want, err = os.ReadFile(dir + "integrity-missing.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err = IntegrityPageText(raw, sha256.Sum256(raw), scope, f.Selection, 7, now, false)
	if err != nil || got != string(want) {
		t.Fatal("missing file or scope-wide gaps differ from the shared review")
	}
}

func TestIntegrityPageMatchAndAttribution(t *testing.T) {
	f := fullIntegrityFrame()
	f.At, f.Until = lastSecond-90, lastSecond
	now := time.Unix(lastSecond, -1)
	for _, manager := range []string{"deb", "rpm", "apk", "unknown"} {
		f.Review.Manager = manager
		result := "drift"
		if manager == "unknown" {
			f.Review.Changed, f.Review.Replaced, f.Review.Content, f.Review.Metadata = 0, 0, 0, 0
			result = "match"
		}
		raw := integrityBytes(t, f)
		got, err := IntegrityPageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, false)
		if err != nil || !strings.Contains(got, "comparison "+result+" / package association "+manager) ||
			!strings.Contains(got, "stale=203 overflow=207 invalidated=204 scan-only=205 incomplete=204") {
			t.Fatal("association, comparison or preceding gap lost", manager)
		}
	}
}

func TestIntegrityPageRefusesInvalidFields(t *testing.T) {
	for name, edit := range map[string]func(*integrityFrame){
		"schema":            func(f *integrityFrame) { f.Schema += ".next" },
		"scope":             func(f *integrityFrame) { f.Scope = strings.Repeat("A", 64) },
		"selection":         func(f *integrityFrame) { f.Selection = strings.Repeat("0", 64); f.Review.SelectionSHA256 = f.Selection },
		"other selection":   func(f *integrityFrame) { f.Review.SelectionSHA256 = f.Scope },
		"zero revision":     func(f *integrityFrame) { f.Revision = 0 },
		"reserved revision": func(f *integrityFrame) { f.Revision++ },
		"future":            func(f *integrityFrame) { f.At++ },
		"expired":           func(f *integrityFrame) { f.Until = f.At },
		"long":              func(f *integrityFrame) { f.Until++ },
		"incident":          func(f *integrityFrame) { f.Review.IncidentSHA256 = strings.Repeat("0", 64) },
		"sequence":          func(f *integrityFrame) { f.Review.Sequence = 0 },
		"reserved sequence": func(f *integrityFrame) { f.Review.Sequence++ },
		"manager":           func(f *integrityFrame) { f.Review.Manager = "unknown\x1b[2J" },
		"match attribution": func(f *integrityFrame) {
			r := &f.Review
			r.Changed, r.Content, r.Replaced, r.Metadata, r.Manager = 0, 0, 0, 0, "rpm"
		},
		"files":              func(f *integrityFrame) { f.Review.Files++ },
		"changed":            func(f *integrityFrame) { f.Review.Changed++ },
		"missing":            func(f *integrityFrame) { f.Review.Missing++ },
		"negative":           func(f *integrityFrame) { f.Review.Metadata = -1 },
		"unexplained change": func(f *integrityFrame) { f.Review.Content, f.Review.Metadata, f.Review.Replaced = 0, 0, 0 },
		"negative signal":    func(f *integrityFrame) { f.Review.Overflow = -1 },
		"window":             func(f *integrityFrame) { f.Review.Incomplete++ },
		"signal overflow":    func(f *integrityFrame) { f.Review.ScanOnly = math.MaxInt },
		"link overflow":      func(f *integrityFrame) { f.Review.Contradicting = math.MaxInt },
		"no claims": func(f *integrityFrame) {
			r := &f.Review
			r.Supporting, r.Contradicting, r.Inconclusive, r.Unknown = 0, 0, 0, 0
			r.Hypotheses, r.Unresolved, r.StaleClaims, r.PartialClaims = 0, 0, 0, 0
		},
		"stale unknown":   func(f *integrityFrame) { f.Review.StaleClaims, f.Review.PartialClaims = 151, 0 },
		"partial":         func(f *integrityFrame) { f.Review.PartialClaims++ },
		"hypotheses":      func(f *integrityFrame) { f.Review.Hypotheses++ },
		"unresolved":      func(f *integrityFrame) { f.Review.Unresolved++ },
		"missing claims":  func(f *integrityFrame) { f.Review.MissingClaims++ },
		"missing sources": func(f *integrityFrame) { f.Review.MissingSources++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := fullIntegrityFrame()
			now := time.Unix(f.At, 0)
			edit(&f)
			raw := integrityBytes(t, f)
			if got, err := IntegrityPageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, false); err != ErrFrame || got != "" {
				t.Fatal("invalid comparison disclosed content")
			}
		})
	}
}

func TestIntegrityPageRequiresCanonicalBytes(t *testing.T) {
	f := fullIntegrityFrame()
	now := time.Unix(f.At, 0)
	valid := string(integrityBytes(t, f))
	for name, input := range map[string]string{
		"empty":     "",
		"oversize":  strings.Repeat(" ", MaxIntegrityPageBytes+1),
		"unknown":   strings.Replace(valid, "{", "{\"Extra\":true,", 1),
		"raw field": strings.Replace(valid, "\"Review\":{", "\"Review\":{\"Path\":\"private\",", 1),
		"duplicate": strings.Replace(valid, "\"Files\":", "\"Files\":32,\"Files\":", 1),
		"alias":     strings.Replace(valid, "Manager", "manager", 1),
		"order":     strings.Replace(valid, "\"Files\":32,\"Changed\":32", "\"Changed\":32,\"Files\":32", 1),
		"escape":    strings.Replace(valid, "unknown", "\\u0075nknown", 1),
		"newline":   valid + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(input)
			if got, err := IntegrityPageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, false); err != ErrFrame || got != "" {
				t.Fatal("noncanonical page disclosed content")
			}
		})
	}
}
