package barracuda

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// ArchivedWindow contains four finite private streams in independent custody.
// Callers pin the files and signing authority, keep them immutable during
// review and close their own readers. Never infer Pins from archive contents.
type ArchivedWindow struct {
	Pair, Segment, Checkpoint, Signature io.Reader `json:"-"`
	Pins                                 Recovery  `json:"-"`
}

func readPart(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, errInput
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, errInput
	}
	return data, nil
}

func (w ArchivedWindow) reopen() (History, error) {
	p, err := ReadPair(w.Pair)
	if err != nil || p.inputSHA256 != w.Pins.InputSHA256 || p.first.scope != w.Pins.Scope {
		return History{}, errInput
	}
	doc, err := readPart(w.Checkpoint, v5.MaxCheckpointBytes)
	if err != nil || digest(doc) != w.Pins.Expected.PreviousSHA256 {
		return History{}, errInput
	}
	sig, err := readPart(w.Signature, ed25519.SignatureSize)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return History{}, errInput
	}
	data, err := readPart(w.Segment, v5.MaxJournalScanBytes)
	if err != nil {
		return History{}, errInput
	}
	return p.Recover(data, doc, sig, w.Pins)
}

// RecoverReplay reopens original exports and signed records one window at
// a time. No partial index survives a missing file or a late read failure.
func RecoverReplay(report []byte, start, end v5.JournalCheckpointAnchor, archive ...ArchivedWindow) (ReplayIndex, error) {
	expected, err := v5.DecodeBarracudaReplay(report)
	if err != nil || len(archive) != expected.Windows {
		return ReplayIndex{}, errInput
	}
	frozen := bytes.Clone(report)
	parts := slices.Clone(archive)
	cursor := start
	for i, w := range parts {
		key := w.Pins.Context.Authority.PublicKey
		if len(key) != ed25519.PublicKeySize || w.Pins.Context.Anchor != cursor {
			return ReplayIndex{}, errInput
		}
		parts[i].Pins.Context.Authority.PublicKey = bytes.Clone(key)
		cursor = w.Pins.Expected
	}
	if cursor != end {
		return ReplayIndex{}, errInput
	}
	windows := make([]History, len(parts))
	for i, w := range parts {
		windows[i], err = w.reopen()
		if err != nil {
			return ReplayIndex{}, errInput
		}
	}
	return VerifyReplay(frozen, start, end, windows...)
}

// FirstHistory selects the first authenticated receipt for a plan review.
// Require the entire interval to precede review and keep the plan signer
// independent of every journal signer, including rotated keys.
func (r ReplayIndex) FirstHistory(lock Lock, signer ed25519.PublicKey, at time.Time) (History, error) {
	if len(signer) != ed25519.PublicKeySize || len(r.windows) < 2 {
		return History{}, errInput
	}
	for _, window := range r.windows {
		if window.recordedAt.After(at) || window.UsesJournalKey(signer) {
			return History{}, errInput
		}
	}
	origin, err := r.origin(lock)
	if err != nil {
		return History{}, errInput
	}
	if _, err := origin.Correlate(lock); err != nil {
		return History{}, errInput
	}
	return origin, nil
}
