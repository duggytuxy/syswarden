//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type apkProcessDigestReader struct {
	reader  io.Reader
	largest int
	read    func([]byte) (int, error)
}

func (r *apkProcessDigestReader) Read(p []byte) (int, error) {
	if len(p) > r.largest {
		r.largest = len(p)
	}
	if r.read != nil {
		return r.read(p)
	}
	return r.reader.Read(p)
}

func TestAPKProcessExecutableDigestBounded(t *testing.T) {
	data := bytes.Repeat([]byte("complete executable bytes\n"), 65536)
	reader := &apkProcessDigestReader{reader: bytes.NewReader(data)}
	got, err := hashAPKProcessExecutable(t.Context(), reader, int64(len(data)))
	if err != nil || got != apkTransitionDigest(data) {
		t.Fatal("complete digest differs", err)
	}
	if reader.largest > 32*1024 {
		t.Fatal("whole-image read requested", reader.largest)
	}
	// Growth is detected with at most one byte beyond the original size.
	grown := strings.NewReader("abcdef")
	if got, err = hashAPKProcessExecutable(t.Context(), grown, 3); err == nil || got != "" || grown.Len() != 2 {
		t.Fatal("growth was not bounded and refused", got, err, grown.Len())
	}
}

func TestAPKProcessExecutableDigestRefusals(t *testing.T) {
	for _, kind := range []string{"nil-context", "nil-reader", "zero-size", "oversized", "short", "long", "io-error", "zero-progress", "negative-read", "oversized-read", "cancelled", "cancel-during-read", "error-after-exact-bytes"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			var reader io.Reader = strings.NewReader("abc")
			size := int64(3)
			failure := errors.New("injected I/O failure")
			switch kind {
			case "nil-context":
				ctx = nil
			case "nil-reader":
				reader = nil
			case "zero-size":
				size = 0
			case "oversized":
				size = maximumAPKExecutionHelperBytes + 1
			case "short":
				reader = strings.NewReader("ab")
			case "long":
				reader = strings.NewReader("abcd")
			case "io-error":
				reader = &apkProcessDigestReader{read: func([]byte) (int, error) { return 0, failure }}
			case "zero-progress":
				reader = &apkProcessDigestReader{read: func([]byte) (int, error) { return 0, nil }}
			case "negative-read":
				reader = &apkProcessDigestReader{read: func([]byte) (int, error) { return -1, nil }}
			case "oversized-read":
				reader = &apkProcessDigestReader{read: func(p []byte) (int, error) { return len(p) + 1, nil }}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "cancel-during-read":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				reader = &apkProcessDigestReader{read: func(p []byte) (int, error) { copy(p, "abc"); cancel(); return 3, io.EOF }}
			case "error-after-exact-bytes":
				reader = &apkProcessDigestReader{read: func(p []byte) (int, error) { copy(p, "abc"); return 3, failure }}
			}
			got, err := hashAPKProcessExecutable(ctx, reader, size)
			if err == nil || got != "" {
				t.Fatal("unproven digest returned", got, err)
			}
			if strings.HasPrefix(kind, "cancel") && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost", err)
			}
			if (kind == "io-error" || kind == "error-after-exact-bytes") && !errors.Is(err, failure) {
				t.Fatal("I/O error lost", err)
			}
		})
	}
}
