package observation

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"
	"testing/iotest"
)

// btfSample uses a single pointer type and a short string table.
func btfSample(header uint32) []byte {
	var layout uint32
	if header == 32 {
		layout = 12
	}
	b := make([]byte, header+layout+12+4)
	le := binary.LittleEndian
	le.PutUint16(b, 0xeb9f)
	b[2] = 1
	le.PutUint32(b[4:], header)
	le.PutUint32(b[8:], layout)
	le.PutUint32(b[12:], 12)
	le.PutUint32(b[16:], layout+12)
	le.PutUint32(b[20:], 4)
	if header == 32 {
		le.PutUint32(b[28:], layout)
	}
	le.PutUint32(b[header+layout+4:], 2<<24)
	copy(b[len(b)-4:], "\x00ab\x00")
	return b
}

func TestInspectBTFDigest(t *testing.T) {
	old := btfSample(24)
	noLayout := append(make([]byte, 32), old[24:]...)
	copy(noLayout, old[:24])
	binary.LittleEndian.PutUint32(noLayout[4:], 32)
	for _, b := range [][]byte{old, noLayout, btfSample(32)} {
		pin := sha256.Sum256(b)
		for _, r := range []io.Reader{
			bytes.NewReader(b),
			iotest.OneByteReader(bytes.NewReader(b)),
			iotest.DataErrReader(bytes.NewReader(b)),
		} {
			if got := inspectBTF(r, pin); got != BTFMatched {
				t.Errorf("length %d, reader %T: got %q, want a match", len(b), r, got)
			}
		}
		if got := inspectBTF(bytes.NewReader(b), [32]byte{}); got != BTFUnpinned {
			t.Errorf("missing pin: got %q", got)
		}
		b[len(b)-2] ^= 1
		if got := inspectBTF(bytes.NewReader(b), pin); got != BTFMismatch {
			t.Errorf("changed content: got %q", got)
		}
	}
}

func TestInspectBTFMalformed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset int
		value  uint32
	}{
		{"wrong byte order", 0, 0x019feb},
		{"unknown version", 0, 0x02eb9f},
		{"unknown flags", 0, 0x0101eb9f},
		{"short header", 4, 20},
		{"partial extension", 4, 28},
		{"unknown extension", 4, 36},
		{"type overlaps layout", 8, 8},
		{"type offset wraps", 8, 0xfffffff8},
		{"short type", 12, 8},
		{"unaligned type length", 12, 13},
		{"string table overlaps types", 16, 23},
		{"string table gap", 16, 25},
		{"empty string table", 20, 0},
		{"string length wraps", 20, 0xffffffff},
		{"layout overlaps types", 24, 12},
		{"partial layout entry", 28, 11},
		{"layout length wraps", 28, 0xfffffffc},
		{"missing initial null", 56, 1},
		{"missing final null", 56, 1 << 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := btfSample(32)
			binary.LittleEndian.PutUint32(b[tc.offset:], tc.value)
			if got := inspectBTF(bytes.NewReader(b), sha256.Sum256(b)); got != BTFInvalid {
				t.Errorf("got %q despite invalid envelope", got)
			}
		})
	}

	b := btfSample(32)
	for n := 0; n < len(b); n++ {
		if got := inspectBTF(bytes.NewReader(b[:n]), sha256.Sum256(b[:n])); got != BTFInvalid {
			t.Errorf("prefix length %d: got %q", n, got)
		}
	}
	if got := inspectBTF(bytes.NewReader(append(b, 0)), [32]byte{}); got != BTFInvalid {
		t.Errorf("trailing data with no pin: got %q", got)
	}
}

type btfTestRead func([]byte) (int, error)

func (f btfTestRead) Read(p []byte) (int, error) { return f(p) }

func TestInspectBTFReadFailures(t *testing.T) {
	b := btfSample(24)
	pin := sha256.Sum256(b)
	for name, r := range map[string]io.Reader{
		"absent": nil,
		"error":  iotest.ErrReader(io.ErrUnexpectedEOF),
		"error with data": btfTestRead(func(p []byte) (int, error) {
			return copy(p, b), io.ErrUnexpectedEOF
		}),
		"error after data": io.MultiReader(bytes.NewReader(b), iotest.ErrReader(io.ErrUnexpectedEOF)),
		"stall":            btfTestRead(func([]byte) (int, error) { return 0, nil }),
		"negative count":   btfTestRead(func([]byte) (int, error) { return -1, nil }),
		"excess count":     btfTestRead(func(p []byte) (int, error) { return len(p) + 1, nil }),
	} {
		if got := inspectBTF(r, pin); got != BTFUnavailable {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestInspectBTFSizeLimit(t *testing.T) {
	prefix := btfSample(24)
	binary.LittleEndian.PutUint32(prefix[20:], MaxBTFBytes-36)
	supplied := 0
	zeros := btfTestRead(func(p []byte) (int, error) {
		if len(p) > 32<<10 {
			t.Fatalf("unbounded read of %d bytes", len(p))
		}
		clear(p)
		supplied += len(p)
		return len(p), nil
	})
	stream := func() io.Reader { return io.MultiReader(bytes.NewReader(prefix), zeros) }
	digest := sha256.New()
	if _, err := io.CopyN(digest, stream(), MaxBTFBytes); err != nil {
		t.Fatal(err)
	}
	pin := [32]byte(digest.Sum(nil))
	if got := inspectBTF(io.LimitReader(stream(), MaxBTFBytes), pin); got != BTFMatched {
		t.Errorf("exact limit: got %q", got)
	}
	supplied = 0
	if got := inspectBTF(stream(), pin); got != BTFTooLarge || supplied+len(prefix) != MaxBTFBytes+1 {
		t.Errorf("overflow: got %q after %d bytes", got, supplied+len(prefix))
	}
}
