package integrity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"reflect"
	"slices"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// RetainedAudit identifies a private publication and its independent review
// inputs. The segment name locates the bytes and confers no authority.
type RetainedAudit struct {
	Segment     journal.RetainedSegment `json:"-"`
	Approval    BaselineRecord          `json:"-"`
	Comparisons []AuditComparison       `json:"-"`
	// Optional independent selection for this historical approval. Use
	// the original enrollment even if a later approval changed the files.
	ApprovalFiles []File `json:"-"`
}

// ReadReplacementAudit verifies the latest two committed publications for
// a still-enrolled location. Hold a separate read grant for both histories,
// the monitored location and the relationship throughout. No file contents
// are rescanned and the result cannot start or restore a monitor.
func (p LocationPolicy) ReadReplacementAudit(parent, directory *os.File, custody journal.CustodiedWindow, previous, replacement RetainedAudit) (ReplacementAudit, error) {
	return p.ReadReplacementHistory(parent, directory, custody, previous, replacement, nil)
}

// ReadReplacementHistory extends private review through every committed
// restart under the same replacement approval. Grant access to all these
// records and their relationship. Each successor must start stale. No
// earlier report is released if a later comparison cannot be verified.
func (p LocationPolicy) ReadReplacementHistory(parent, directory *os.File, custody journal.CustodiedWindow, previous, replacement RetainedAudit, successors []RetainedAudit) (ReplacementAudit, error) {
	return p.readReplacementAudit(parent, directory, custody, previous, replacement, successors, nil, nil, nil)
}

// An authorized restart can keep every location pin through rotation.
// Recheck the borrowed inputs and original descriptors after lease closure.
func (p LocationPolicy) readReplacementAudit(parent, directory *os.File, custody journal.CustodiedWindow, previous, replacement RetainedAudit, successors []RetainedAudit,
	authorize func() error, rotate func(ReplacementAudit, func() error) error, timeline *retainedTimeline) (ReplacementAudit, error) {
	pinned, err := snapshotHistory(previous, replacement, successors)
	if err != nil {
		return ReplacementAudit{}, err
	}
	before, after := pinned[0], pinned[1]
	// snapshotHistory authenticated both approvals. A separately enrolled
	// selection applies only to the replacement and its successors.
	if p.ApprovalFiles != nil {
		approved, err := DecodeStatement(after.Approval.Document)
		if err != nil || !slices.Equal(p.ApprovalFiles, approved.Files) {
			return ReplacementAudit{}, ErrApproval
		}
	}
	expected := slices.Clone(p.ApprovalFiles)
	binding, root, err := openLocation(parent, p.Chain, after.Approval.Authority.Scope)
	if err != nil {
		return ReplacementAudit{}, err
	}
	if !binding.bindAttributes(p.XAttrsSHA256) {
		return ReplacementAudit{}, errors.Join(ErrCaptureScope, root.Close(), binding.close())
	}
	chain := slices.Clone(p.Chain)
	segments := make([]journal.RetainedSegment, len(pinned))
	for i, entry := range pinned {
		segments[i] = entry.boundedSegment()
	}
	var review ReplacementAudit
	unchanged := func() bool {
		return slices.Equal(expected, p.ApprovalFiles) && slices.Equal(chain, p.Chain) && slices.Equal(binding.attrs, p.XAttrsSHA256) &&
			reflect.DeepEqual(before, previous) && reflect.DeepEqual(after, replacement) &&
			(len(successors) == 0 || reflect.DeepEqual(pinned[2:], successors))
	}
	recheck := func() error {
		if !unchanged() {
			return ErrAudit
		}
		return binding.check()
	}
	if authorize != nil {
		if err = authorize(); err == nil {
			err = recheck()
		}
	}
	var windows []journal.PublishedWindow
	if err == nil {
		windows, err = custody.ReadRetainedWindows(directory, segments)
		if err == nil && !unchanged() {
			err = ErrAudit
		}
	}
	if err == nil {
		review, err = replayHistory(pinned, windows, timeline)
	}
	if err == nil && rotate != nil {
		if err = recheck(); err == nil {
			err = rotate(review, recheck)
		}
	}
	// Keep the original root and every ancestor pinned through replay.
	if err = errors.Join(err, binding.check(), root.Close(), binding.close()); err != nil {
		return ReplacementAudit{}, errors.Join(ErrAudit, err)
	}
	return review, nil
}

func (p RetainedAudit) publication() AuditPublication {
	return AuditPublication{Approval: p.Approval, Trust: p.Segment.Trust, Comparisons: p.Comparisons}
}

// Apply the tighter audit limits before reading each private segment.
func (p RetainedAudit) boundedSegment() journal.RetainedSegment {
	p.Segment.Trust.MaxBytes = min(p.Segment.Trust.MaxBytes, maxAuditFrames*(32<<10))
	p.Segment.Trust.MaxFrames = min(p.Segment.Trust.MaxFrames, maxAuditFrames)
	return p.Segment
}

// The custody backend can refresh borrowed buffers on acquisition or
// release. Check lengths before copying, then compare after its last call.
func (p RetainedAudit) snapshot() (RetainedAudit, error) {
	a, trust := p.Approval, p.Segment.Trust
	if len(p.Comparisons) > MaxAuditScans || len(trust.Source.Authority.PublicKey) != ed25519.PublicKeySize ||
		trust.MaxBytes <= 0 || trust.MaxBytes > contracts.MaxJournalScanBytes ||
		trust.MaxFrames <= 0 || trust.MaxFrames > contracts.MaxJournalScanFrames {
		return RetainedAudit{}, ErrAudit
	}
	approved, err := VerifyBaseline(a.Document, a.Signature, a.Authority, a.Before, a.Expected)
	if err != nil {
		return RetainedAudit{}, err
	}
	if p.ApprovalFiles != nil {
		if !slices.Equal(p.ApprovalFiles, approved.Files) {
			return RetainedAudit{}, ErrApproval
		}
		p.ApprovalFiles = slices.Clone(p.ApprovalFiles)
	}
	p.Segment.Trust.Source.Authority.PublicKey = bytes.Clone(trust.Source.Authority.PublicKey)
	p.Approval.Document = bytes.Clone(a.Document)
	p.Approval.Signature = bytes.Clone(a.Signature)
	p.Approval.Authority.PublicKey = bytes.Clone(a.Authority.PublicKey)
	p.Approval.Authority.Scope.Paths = slices.Clone(a.Authority.Scope.Paths)
	p.Comparisons = slices.Clone(p.Comparisons)
	for i, input := range p.Comparisons {
		if len(input.Files) != len(a.Authority.Scope.Paths) {
			return RetainedAudit{}, ErrAudit
		}
		p.Comparisons[i].Files = slices.Clone(input.Files)
		if input.Package != nil {
			witness := *input.Package
			if len(witness.Document) > MaxPackageStatementBytes || len(witness.Signature) != ed25519.SignatureSize ||
				len(witness.Authority.PublicKey) != ed25519.PublicKeySize {
				return RetainedAudit{}, ErrAudit
			}
			witness.Document = bytes.Clone(witness.Document)
			witness.Signature = bytes.Clone(witness.Signature)
			witness.Authority.PublicKey = bytes.Clone(witness.Authority.PublicKey)
			p.Comparisons[i].Package = &witness
		}
	}
	return p, nil
}
