package journal

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"

	contracts "syswarden-core/contracts/v5"
)

// PublishedWindow owns the exact private bytes of a historical publication.
// Keep them out of logs and public exports. A consumer must authenticate the
// bytes against its own trusted context before relying on a mutable copy.
type PublishedWindow struct {
	Data, Checkpoint, Signature []byte `json:"-"`
}

// ReadPublishedWindow requires separate authorization to read raw events.
// Supply independently protected anchors and current signer policy. The read
// verifies the complete publication under the directory lock and neither
// advances continuity nor grants permission to disclose the result.
func ReadPublishedWindow(directory *os.File, name string, trust contracts.JournalExportContext) (PublishedWindow, error) {
	result, err := readPublished(directory, name, trust)
	if err != nil {
		return PublishedWindow{}, err
	}
	return result.window, nil
}

// ReadBoundWindow returns the private window and the lowercase SHA-256 hex
// digest of its canonical export receipt from one locked historical read.
// The caller must authorize raw access and supply independent anchors and
// signer policy as for ReadPublishedWindow. The digest binds the original
// publication and cannot authenticate later edits to the returned slices.
func ReadBoundWindow(directory *os.File, name string, trust contracts.JournalExportContext) (PublishedWindow, string, error) {
	result, err := readPublished(directory, name, trust)
	if err != nil {
		return PublishedWindow{}, "", err
	}
	return result.window, result.receiptSHA256, nil
}

// ExportPublishedSegment produces a digest-only receipt under the directory
// lock. The caller supplies independent historical anchors and signer policy.
// Neither the segment nor its publication is modified or adopted as current.
func ExportPublishedSegment(directory *os.File, name string, trust contracts.JournalExportContext) ([]byte, error) {
	result, err := readPublished(directory, name, trust)
	if err != nil {
		return nil, err
	}
	return result.receipt, nil
}

// All readers use the same authenticated scan and storage rechecks. Only
// the digest-only receipt may leave through ExportPublishedSegment.
type verifiedPublication struct {
	window        PublishedWindow
	receipt       []byte
	receiptSHA256 string
}

func readPublished(directory *os.File, name string, trust contracts.JournalExportContext) (*verifiedPublication, error) {
	limits := Limits{MaxBytes: trust.MaxBytes, MaxFrames: trust.MaxFrames}
	s, err := acquire(directory, name, trust.Source.Anchor.Cursor, limits, false)
	if err != nil {
		return nil, err
	}
	return s.exportAndClose(trust)
}

// Only a fresh, private historical handle enters this path. Suppress the
// entire result on any failure, including failure to close a descriptor.
func (s *Segment) exportAndClose(trust contracts.JournalExportContext) (*verifiedPublication, error) {
	out, err := s.exportPublication(trust)
	if err = errors.Join(err, s.Close()); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Segment) exportPublication(trust contracts.JournalExportContext) (*verifiedPublication, error) {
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
	receipt, err := contracts.RedactJournalSegment(data, checkpoint, signature, trust)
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
	return &verifiedPublication{
		window:        PublishedWindow{Data: data, Checkpoint: checkpoint, Signature: signature},
		receipt:       receipt,
		receiptSHA256: recoveryDigest(receipt),
	}, nil
}
