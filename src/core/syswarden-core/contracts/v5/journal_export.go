package v5

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

const (
	JournalExportSchema   = "syswarden.journal-export.v1"
	MaxJournalExportBytes = 512
	exportOriginDomain    = "syswarden/journal-export/origin/v1\x00"
)

var (
	ErrJournalExportAnchor   = errors.New("journal export does not match the independently expected checkpoint")
	ErrJournalExportMismatch = errors.New("journal export does not match the authenticated source")
)

// JournalExportContext pins both ends of a historical publication. ExpectedNext
// must come from protected continuity state, never from the file being exported.
// The caller must separately authorize access and disclosure.
type JournalExportContext struct {
	Source       JournalCheckpointContext
	ExpectedNext JournalCheckpointAnchor
	MaxBytes     int
	MaxFrames    int
}

// No field accepts a string from the source, even one that looks like a digest.
// A caller can verify exact bytes but cannot supply a partially redacted record.
type journalExport struct {
	Schema           string `json:"schema"`
	Integrity        string `json:"integrity"`
	UpstreamCoverage string `json:"upstream_coverage"`
	CheckpointSHA256 string `json:"checkpoint_sha256"`
	OriginSHA256     string `json:"origin_sha256"`
	SegmentSHA256    string `json:"segment_sha256"`
	SegmentBytes     string `json:"segment_bytes"`
	Frames           string `json:"frames"`
}

// RedactJournalSegment returns a deterministic receipt for one complete segment.
// It never exports a valid prefix, a raw observation or a proposed trust anchor.
// A valid signature alone cannot select between two signed forks.
func RedactJournalSegment(data, checkpoint, signature []byte, trust JournalExportContext) ([]byte, error) {
	scan, next, err := ReadAuthenticatedJournalSegment(data, checkpoint, signature, trust.Source, trust.MaxBytes, trust.MaxFrames)
	if err != nil {
		return nil, err
	}
	if next != trust.ExpectedNext {
		return nil, ErrJournalExportAnchor
	}
	// The verifier enforces fixed Ed25519 key and signature sizes. Bind the
	// exact authority and signature without disclosing a stable key identifier.
	origin := sha256.New()
	_, _ = origin.Write([]byte(exportOriginDomain))
	_, _ = origin.Write(trust.Source.Authority.PublicKey)
	_, _ = origin.Write(signature)
	_, _ = origin.Write(checkpoint)
	out, err := json.Marshal(journalExport{
		Schema: JournalExportSchema, Integrity: "authenticated_segment", UpstreamCoverage: "unknown",
		CheckpointSHA256: journalDigest(checkpoint), OriginSHA256: hex.EncodeToString(origin.Sum(nil)),
		SegmentSHA256: journalDigest(data), SegmentBytes: strconv.Itoa(scan.VerifiedBytes), Frames: strconv.Itoa(len(scan.Records)),
	})
	if err != nil || len(out) > MaxJournalExportBytes {
		return nil, ErrJournalExportMismatch
	}
	return out, nil
}

// VerifyJournalExport independently reproduces the receipt from protected
// originals. Compare the entire canonical representation. No field, selector
// or key from the untrusted export participates in verification.
func VerifyJournalExport(receipt, data, checkpoint, signature []byte, trust JournalExportContext) error {
	if len(receipt) == 0 || len(receipt) > MaxJournalExportBytes {
		return ErrJournalExportMismatch
	}
	expected, err := RedactJournalSegment(data, checkpoint, signature, trust)
	if err != nil {
		return err
	}
	if !bytes.Equal(receipt, expected) {
		return ErrJournalExportMismatch
	}
	return nil
}
