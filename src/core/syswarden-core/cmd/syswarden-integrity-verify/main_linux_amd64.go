// Command syswarden-integrity-verify assesses one redacted proof offline.
// The administrator must provision descriptor 3 and the clock independently.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"syswarden-core/capsule"
)

const (
	trustedSchema   = "syswarden.integrity-verifier.v1"
	maxTrustedBytes = 8192
	success         = "Authentic redacted integrity statement. Completeness unknown.\n"
	failure         = "Integrity verification failed.\n"
)

type trustedInputs struct {
	Schema   string                      `json:"schema"`
	Expected capsule.IntegrityCommitment `json:"expected"`
	Trust    capsule.Trust               `json:"trust"`
}

type verifier struct {
	proof, trusted *os.File
	now            func() time.Time
}

func main() {
	v := verifier{proof: os.Stdin, trusted: os.NewFile(3, "trusted"), now: time.Now}
	os.Exit(v.run(os.Args[1:], os.Stdout, os.Stderr))
}

func (v verifier) run(args []string, stdout, stderr *os.File) int {
	if len(args) != 1 || args[0] != "--trusted-fd=3" || !v.verify() {
		v.write(stderr, failure)
		return 1
	}
	if !v.write(stdout, success) {
		return 1
	}
	return 0
}

// Emit a single fixed line only after assessment. Do not append a verdict
// or diagnostic to either input through a separately opened descriptor.
func (v verifier) write(out *os.File, line string) bool {
	dst, err := out.Stat()
	if err != nil {
		return false
	}
	if dst.Mode().IsRegular() {
		for _, f := range []*os.File{v.proof, v.trusted} {
			if src, err := f.Stat(); err == nil && os.SameFile(src, dst) {
				return false
			}
		}
	}
	n, err := out.WriteString(line)
	return err == nil && n == len(line)
}

func inspect(f *os.File, limit int64, private bool) (syscall.Stat_t, bool) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return syscall.Stat_t{}, false
	}
	st := *info.Sys().(*syscall.Stat_t)
	if private && (st.Nlink != 1 || (st.Uid != 0 && int64(st.Uid) != int64(os.Geteuid())) ||
		(st.Mode != unix.S_IFREG|0400 && st.Mode != unix.S_IFREG|0600)) {
		return syscall.Stat_t{}, false
	}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH|unix.O_APPEND) != unix.O_RDONLY {
		return syscall.Stat_t{}, false
	}
	offset, err := f.Seek(0, io.SeekCurrent)
	// Reading may advance atime. Retain ctime and mtime in all comparisons.
	st.Atim = syscall.Timespec{}
	return st, err == nil && offset == 0
}

func readExact(f *os.File, size int64) []byte {
	b := make([]byte, size+1)
	n, err := f.ReadAt(b, 0)
	if err != io.EOF || int64(n) != size {
		return nil
	}
	return b[:n]
}

func (v verifier) verify() bool {
	proof, ok := inspect(v.proof, capsule.MaxBytes, false)
	if !ok {
		return false
	}
	trusted, ok := inspect(v.trusted, maxTrustedBytes, true)
	if !ok || (proof.Dev == trusted.Dev && proof.Ino == trusted.Ino) {
		return false
	}
	data := readExact(v.proof, proof.Size)
	raw := readExact(v.trusted, trusted.Size)
	var in trustedInputs
	if data == nil || json.Unmarshal(raw, &in) != nil || in.Schema != trustedSchema {
		return false
	}
	// Exact re-encoding rejects aliases, duplicate keys, unknown fields,
	// alternative byte encodings and trailing whitespace at every depth.
	canonical, err := json.Marshal(in)
	if err != nil || !bytes.Equal(raw, canonical) {
		return false
	}

	start := v.now().UTC()
	report, err := capsule.VerifyIntegrity(data, in.Expected, in.Trust, start.Unix())
	if err != nil || !report.Authentic || !report.Redacted {
		return false
	}
	if after, ok := inspect(v.proof, capsule.MaxBytes, false); !ok || after != proof {
		return false
	}
	if after, ok := inspect(v.trusted, maxTrustedBytes, true); !ok || after != trusted {
		return false
	}
	// Compare wall clocks even for a rollback within the same Unix second.
	end := v.now().UTC()
	s := in.Trust.Snapshot
	return !end.Before(start) && end.Unix() < min(in.Expected.ValidUntil, s.NotAfter, s.FreshUntil)
}
