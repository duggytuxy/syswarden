package integrity

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"time"

	contracts "syswarden-core/contracts/v5"
)

var ErrComparison = errors.New("file integrity comparison does not match the retained evidence")

// Comparison reports changes by selection index. A verified package
// association neither approves a change nor establishes its cause.
type Comparison struct {
	Changes []Change
	Manager string
}

// VerifyComparison checks an acknowledged comparison against the protected
// approval and the complete private selection. Supply the pre-append cursor
// and exact payload from an independently authenticated journal. The caller
// checks journal key separation and producer authority. No live files are
// read. A comparison cannot establish coverage before or after this scan.
func VerifyComparison(record BaselineRecord, files []File, cursor contracts.JournalCursor, payload []byte, proof *PackageEvidence) (Comparison, error) {
	a := record.Authority
	s, err := VerifyBaseline(record.Document, record.Signature, a, record.Before, record.Expected)
	if err != nil {
		return Comparison{}, err
	}
	if cursor.Identity != s.Identity || cursor.NextSequence == math.MaxUint64 ||
		len(files) != len(s.Files) || !validSelection(files, s.Root, true) {
		return Comparison{}, ErrComparison
	}
	for i, f := range files {
		if f.Path != s.Files[i].Path {
			return Comparison{}, ErrComparison
		}
	}
	event, err := contracts.DecodeEvent(payload)
	if err != nil {
		return Comparison{}, ErrComparison
	}
	// Review expiry limits the approval decision. A later comparison may
	// still use that approved head, but cannot predate its proposal.
	at, err := time.Parse(time.RFC3339Nano, event.ReceivedAt)
	issued, _, _ := s.times()
	if err != nil || at.Before(issued) {
		return Comparison{}, ErrComparison
	}
	out := Comparison{Changes: compareFiles(s.Files, files), Manager: "unknown"}
	code := "fim_match"
	if len(out.Changes) != 0 {
		code = "fim_drift"
	}
	attr := event.Context.Attribution
	if !validAttributionField(code, attr) {
		return Comparison{}, ErrComparison
	}
	digest := observationDigest(record.Expected, files)
	expected, err := encodeIntegrityEvent(cursor, at, code, digest, attr)
	if err != nil || !bytes.Equal(payload, expected) {
		return Comparison{}, ErrComparison
	}
	if attr.State == contracts.Present {
		manager, tx := attributeChange(proof, a.Scope, record.Expected, digest, at, a.PublicKey)
		if tx != "" && manager+"."+tx == attr.Value {
			out.Manager = manager
		}
	}
	return out, nil
}

// A well-formed attribution is a claim only. VerifyComparison checks
// the independent package evidence before naming any manager.
func validAttributionField(code string, attr contracts.Field) bool {
	if attr.State == contracts.Unavailable {
		return attr.Value == ""
	}
	manager, tx, ok := strings.Cut(attr.Value, ".")
	return code == "fim_drift" && attr.State == contracts.Present && ok && validPackageManager(manager) && validPackageDigest(tx)
}
