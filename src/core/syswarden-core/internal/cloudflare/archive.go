package cloudflare

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"slices"
	"time"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
)

// RetainedExport binds one original uncompressed export to a signed segment.
// The caller supplies independent pins and closes its four private readers.
type RetainedExport struct {
	Export, Frames, Checkpoint, Signature io.Reader `json:"-"`
	Pins                                  Recovery  `json:"-"`
}

func readRetained(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, errInput
	}
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errInput
	}
	return b, nil
}

func (w RetainedExport) reopen(scope config.CloudflareConfig) (Batch, time.Time, error) {
	batch, err := Read(w.Export, scope)
	if err != nil || batch.digest != w.Pins.ExportSHA256 {
		return Batch{}, time.Time{}, errInput
	}
	cp, err := readRetained(w.Checkpoint, v5.MaxCheckpointBytes)
	if err != nil || digest(cp) != w.Pins.Expected.PreviousSHA256 {
		return Batch{}, time.Time{}, errInput
	}
	sig, err := readRetained(w.Signature, ed25519.SignatureSize)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Batch{}, time.Time{}, errInput
	}
	segment, err := readRetained(w.Frames, v5.MaxJournalScanBytes)
	if err != nil {
		return Batch{}, time.Time{}, errInput
	}
	window := ChainWindow{Batch: batch, Frames: segment, Checkpoint: cp, Signature: sig, Pins: w.Pins}
	at, err := window.authenticate()
	if err != nil {
		return Batch{}, time.Time{}, errInput
	}
	return batch, at, nil
}

// RecoverChanges rebuilds the comparison after restart, retaining decoded
// rows but only reading one private journal segment at a time. Neither the
// approved scope nor the two outer anchors may come from the input streams.
func RecoverChanges(scope config.CloudflareConfig, start, end v5.JournalCheckpointAnchor, exports ...RetainedExport) (v5.CloudflareChanges, error) {
	if !scope.ObservationSelected() || len(exports) < 2 || len(exports) > v5.MaxCloudflareExports {
		return v5.CloudflareChanges{}, errInput
	}
	frozen := slices.Clone(exports)
	cursor := start
	for i, w := range frozen {
		key := w.Pins.Context.Authority.PublicKey
		if len(key) != ed25519.PublicKeySize || cursor != w.Pins.Context.Anchor || w.Pins.Account != frozen[0].Pins.Account ||
			(i > 0 && !frozen[i-1].Pins.Received.Before(w.Pins.Received)) {
			return v5.CloudflareChanges{}, errInput
		}
		frozen[i].Pins.Context.Authority.PublicKey = bytes.Clone(key)
		cursor = w.Pins.Expected
	}
	if cursor != end {
		return v5.CloudflareChanges{}, errInput
	}
	batches := make([]Batch, len(frozen))
	var previous time.Time
	for i, w := range frozen {
		if previous.After(w.Pins.Received) {
			return v5.CloudflareChanges{}, errInput
		}
		b, at, err := w.reopen(scope)
		if err != nil {
			return v5.CloudflareChanges{}, errInput
		}
		batches[i], previous = b, at
	}
	return changes(batches)
}
