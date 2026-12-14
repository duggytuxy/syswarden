package observation

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"slices"
)

// MaxBTFBytes bounds the kernel BTF input. One extra byte detects overflow.
const MaxBTFBytes = 16 << 20

// BTFState reports only a structural envelope check and a digest comparison.
// A match does not establish type compatibility or authorize any operation.
type BTFState string

const (
	BTFUnknown     BTFState = ""
	BTFUnavailable BTFState = "unavailable"
	BTFInvalid     BTFState = "invalid"
	BTFTooLarge    BTFState = "too_large"
	BTFUnpinned    BTFState = "unpinned"
	BTFMismatch    BTFState = "mismatch"
	BTFMatched     BTFState = "matched"
)

// inspectBTF compares a bounded stream with an independently enrolled digest.
func inspectBTF(r io.Reader, expected [32]byte) BTFState {
	if r == nil {
		return BTFUnavailable
	}

	digest := sha256.New()
	var buf [32 << 10]byte
	var envelope btfEnvelope
	total := 0
	for {
		n, err := readBTFChunk(r, buf[:min(len(buf), MaxBTFBytes+1-total)])
		if err != nil && err != io.EOF {
			return BTFUnavailable
		}
		if n > MaxBTFBytes-total {
			return BTFTooLarge
		}
		if total == 0 {
			envelope = parseBTFEnvelope(buf[:n])
		}
		for _, pos := range [...]int{envelope.firstStringByte, envelope.lastStringByte} {
			if pos >= total && pos < total+n && buf[pos-total] != 0 {
				envelope = btfEnvelope{}
			}
		}
		digest.Write(buf[:n])
		total += n
		if err == io.EOF {
			break
		}
	}

	if envelope.size == 0 || total != envelope.size {
		return BTFInvalid
	}
	if expected == [32]byte{} {
		return BTFUnpinned
	}
	if !slices.Equal(digest.Sum(nil), expected[:]) {
		return BTFMismatch
	}
	return BTFMatched
}

// Keep short reads together so the first chunk contains the whole header.
// Even an error returned alongside a full chunk must reach the caller.
func readBTFChunk(r io.Reader, dst []byte) (int, error) {
	used := 0
	for used < len(dst) {
		n, err := r.Read(dst[used:])
		if n < 0 || n > len(dst)-used || (n == 0 && err == nil) {
			return used, io.ErrNoProgress
		}
		used += n
		if err != nil {
			return used, err
		}
	}
	return used, nil
}

type btfEnvelope struct {
	size, firstStringByte, lastStringByte int
}

// parseBTFEnvelope recognizes the two little-endian v1 headers in linux/btf.h.
// All section offsets are relative to the header end. Decode into 64-bit ints
// on AMD64 before adding offsets and lengths from the 32-bit wire fields.
func parseBTFEnvelope(b []byte) btfEnvelope {
	le := binary.LittleEndian
	if len(b) < 24 || le.Uint16(b) != 0xeb9f || b[2] != 1 || b[3] != 0 {
		return btfEnvelope{}
	}
	header := int(le.Uint32(b[4:]))
	if (header != 24 && header != 32) || len(b) < header {
		return btfEnvelope{}
	}

	type section struct{ off, size int }
	readSection := func(i int) section {
		return section{int(le.Uint32(b[i:])), int(le.Uint32(b[i+4:]))}
	}
	types, names := readSection(8), readSection(16)
	if types.off%4 != 0 || types.size < 12 || types.size%4 != 0 || names.size == 0 {
		return btfEnvelope{}
	}
	var layout section
	if header == 32 {
		layout = readSection(24)
		// Each btf_layout is four bytes. A kind uses seven bits.
		if layout.size%4 != 0 || layout.size > 128*4 || (layout.size == 0 && layout.off != 0) {
			return btfEnvelope{}
		}
	}

	sections := [...]section{types, names, layout}
	slices.SortFunc(sections[:], func(a, b section) int { return cmp.Compare(a.off, b.off) })
	end := 0
	for _, s := range sections {
		if s.size == 0 {
			continue
		}
		if s.off != end || s.size > MaxBTFBytes-header-end {
			return btfEnvelope{}
		}
		end += s.size
	}
	first := header + names.off
	return btfEnvelope{header + end, first, first + names.size - 1}
}
