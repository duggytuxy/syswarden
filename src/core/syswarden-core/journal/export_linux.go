package journal

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"

	contracts "syswarden-core/contracts/v5"
)

// ExportPublishedSegment produces a digest-only receipt under the directory
// lock. The caller supplies independent historical anchors and signer policy.
// Neither the segment nor its publication is modified or adopted as current.
func ExportPublishedSegment(directory *os.File, name string, trust contracts.JournalExportContext) ([]byte, error) {
	limits := Limits{MaxBytes: trust.MaxBytes, MaxFrames: trust.MaxFrames}
	s, err := acquire(directory, name, trust.Source.Anchor.Cursor, limits, false)
	if err != nil {
		return nil, err
	}
	return s.exportAndClose(trust)
}

// Only a fresh, private historical handle enters this path. Suppress the
// receipt on any failure, including failure to close a descriptor.
func (s *Segment) exportAndClose(trust contracts.JournalExportContext) ([]byte, error) {
	out, err := s.exportPublication(trust)
	if err = errors.Join(err, s.Close()); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Segment) exportPublication(trust contracts.JournalExportContext) ([]byte, error) {
	pending, final := checkpointNames(s.name)
	if err := requireAbsent(s.directory, pending); err != nil {
		return nil, err
	}
	bundle, before, err := readCheckpointSnapshot(s.directory, final)
	if err != nil {
		return nil, err
	}
	checkpoint, signature, err := decodeCheckpointBundle(bundle)
	if err != nil {
		return nil, err
	}
	// Reject an untrusted or forked checkpoint before reading event bytes.
	_, next, err := contracts.VerifyJournalCheckpoint(checkpoint, signature, trust.Source)
	if err != nil {
		return nil, err
	}
	if next != trust.ExpectedNext {
		return nil, contracts.ErrJournalExportAnchor
	}
	data, err := s.readExact()
	if err != nil {
		return nil, err
	}
	out, err := contracts.RedactJournalSegment(data, checkpoint, signature, trust)
	if err != nil {
		return nil, err
	}
	// Same-length rewrites need not change the observed timestamps.
	expected := sha256.Sum256(data)
	current, err := s.prefixHash(len(data))
	if err != nil || !bytes.Equal(current.Sum(nil), expected[:]) {
		return nil, errors.Join(ErrChanged, err)
	}
	again, after, err := readCheckpointSnapshot(s.directory, final)
	if err != nil || !sameStamp(before, after) || !bytes.Equal(again, bundle) {
		return nil, errors.Join(ErrChanged, err)
	}
	if err = s.unchanged(); err != nil {
		return nil, err
	}
	if err = requireAbsent(s.directory, pending); err != nil {
		return nil, err
	}
	return out, nil
}
