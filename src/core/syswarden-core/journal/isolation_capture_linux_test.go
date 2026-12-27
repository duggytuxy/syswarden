package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"
)

// Read through the open descriptor without changing the execution offset.
func isolationImageDigest(t *testing.T, image *os.File) string {
	t.Helper()
	info, err := image.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128<<20 {
		t.Fatal("invalid isolation image")
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.NewSectionReader(image, 0, info.Size())); err != nil || n != info.Size() {
		t.Fatal("incomplete isolation image")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Only dedicated private runs request this record. The controller supplies
// a fresh, non-secret correlation value for both suites in one guest.
func captureIsolationRun(t *testing.T, images ...*os.File) {
	run, ok := os.LookupEnv("SYSWARDEN_PRIVATE_ISOLATION_RUN")
	if !ok {
		return
	}
	if !validRecoveryApproval(run) || run == strings.Repeat("0", 64) {
		t.Fatal("invalid isolation run identifier")
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal("missing isolation harness")
	}
	defer func() { _ = self.Close() }()
	fields := []string{run, isolationImageDigest(t, self)}
	for _, image := range images {
		fields = append(fields, isolationImageDigest(t, image))
	}
	t.Logf("SYSWARDEN_PRIVATE_CAPTURE_V1 %s", strings.Join(fields, " "))
}

func TestIsolationCaptureReadsOpenImageWithoutMovingOffset(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "image")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	data := []byte("private image fixture")
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(2, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if isolationImageDigest(t, f) != hex.EncodeToString(sum[:]) {
		t.Fatal("image digest mismatch")
	}
	if offset, err := f.Seek(0, io.SeekCurrent); err != nil || offset != 2 {
		t.Fatal("image read disturbed execution offset")
	}
}
