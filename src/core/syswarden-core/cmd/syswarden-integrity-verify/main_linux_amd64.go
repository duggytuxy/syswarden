// Command syswarden-integrity-verify assesses one redacted proof offline.
// Independently provision trust on descriptor 3, optional permit on 4,
// optional audit directory on 5 or private review and pin on 5 and 6.
// Provide the clock independently and hold custody until exit.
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
	deliverySuccess = "Offline delivery permit verified. Authentic redacted integrity statement. Completeness unknown.\n"
	auditSuccess    = "Offline delivery permit verified. Private review recorded. Authentic redacted integrity statement. Completeness unknown.\n"
	reviewSuccess   = "Private review matched the redacted statement. Delivery unconfirmed. Completeness unknown.\n"
	failure         = "Integrity verification failed.\n"
)

type trustedInputs struct {
	Schema   string                      `json:"schema"`
	Expected capsule.IntegrityCommitment `json:"expected"`
	Trust    capsule.Trust               `json:"trust"`
}

type verifier struct {
	proof, trusted, delivery, audit *os.File
	review, reviewPin               *os.File
	now                             func() time.Time
}

func main() {
	v := verifier{proof: os.Stdin, trusted: os.NewFile(3, "trusted"), now: time.Now}
	if len(os.Args) >= 3 && os.Args[2] == "--delivery-fd=4" {
		v.delivery = os.NewFile(4, "delivery")
	}
	if len(os.Args) >= 4 && os.Args[3] == "--audit-dir-fd=5" {
		v.audit = os.NewFile(5, "audit")
	}
	if len(os.Args) >= 4 && os.Args[3] == "--review-fd=5" {
		v.review = os.NewFile(5, "review")
	}
	if len(os.Args) >= 5 && os.Args[4] == "--review-pin-fd=6" {
		v.reviewPin = os.NewFile(6, "review pin")
	}
	os.Exit(v.run(os.Args[1:], os.Stdout, os.Stderr))
}

func (v verifier) run(args []string, stdout, stderr *os.File) int {
	noReview := v.review == nil && v.reviewPin == nil
	valid := len(args) == 1 && v.delivery == nil && v.audit == nil && noReview
	line := success
	if len(args) >= 2 && args[1] == "--delivery-fd=4" && v.delivery != nil {
		switch {
		case len(args) == 2 && v.audit == nil && noReview:
			valid, line = true, deliverySuccess
		case len(args) == 3 && args[2] == "--audit-dir-fd=5" && v.audit != nil && noReview:
			valid, line = true, auditSuccess
		case len(args) == 4 && args[2] == "--review-fd=5" && args[3] == "--review-pin-fd=6" &&
			v.review != nil && v.reviewPin != nil && v.audit == nil:
			valid, line = true, reviewSuccess
		}
	}
	if !valid || args[0] != "--trusted-fd=3" || !v.verify() {
		v.write(stderr, failure)
		return 1
	}
	if !v.write(stdout, line) {
		return 1
	}
	return 0
}

// Emit a single fixed line only after assessment. Do not append a verdict
// or diagnostic to any input through a separately opened descriptor.
func (v verifier) write(out *os.File, line string) bool {
	dst, err := out.Stat()
	if err != nil {
		return false
	}
	if dst.Mode().IsRegular() {
		for _, f := range []*os.File{v.proof, v.trusted, v.delivery, v.audit, v.review, v.reviewPin} {
			if f == nil {
				continue
			}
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
		(st.Mode != unix.S_IFREG|0400 && st.Mode != unix.S_IFREG|0600) || !noPrivateACL(int(f.Fd()))) {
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
		clear(b)
		return nil
	}
	return b[:n]
}

type inputSnapshot struct {
	file    *os.File
	limit   int64
	private bool
	stat    syscall.Stat_t
	data    []byte
}

func (s inputSnapshot) stable() bool {
	st, ok := inspect(s.file, s.limit, s.private)
	return ok && st == s.stat
}

type verificationInputs []inputSnapshot

func (inputs verificationInputs) wipe() {
	for _, s := range inputs {
		clear(s.data)
	}
}

func (inputs verificationInputs) load() bool {
	for i := range inputs {
		s := &inputs[i]
		st, ok := inspect(s.file, s.limit, s.private)
		if !ok {
			return false
		}
		for _, earlier := range inputs[:i] {
			if earlier.stat.Dev == st.Dev && earlier.stat.Ino == st.Ino {
				return false
			}
		}
		s.stat = st
	}
	for i := range inputs {
		s := &inputs[i]
		s.data = readExact(s.file, s.stat.Size)
		if s.data == nil {
			return false
		}
	}
	return true
}

// Use positional reads throughout. Recheck all bytes before the final
// clock sample and all metadata after it, including descriptor offsets.
func (inputs verificationInputs) recheck(clock func() time.Time) (time.Time, bool) {
	for _, s := range inputs {
		if !s.stable() {
			return time.Time{}, false
		}
		again := readExact(s.file, s.stat.Size)
		equal := bytes.Equal(again, s.data)
		clear(again)
		if !equal {
			return time.Time{}, false
		}
	}
	now := clock().UTC()
	for _, s := range inputs {
		if !s.stable() {
			return time.Time{}, false
		}
	}
	return now, true
}

func (v verifier) verify() bool {
	inputs := verificationInputs{
		{file: v.proof, limit: capsule.MaxBytes},
		{file: v.trusted, limit: maxTrustedBytes, private: true},
	}
	if v.delivery != nil {
		inputs = append(inputs, inputSnapshot{file: v.delivery, limit: capsule.MaxIntegrityPermitBytes, private: true})
	}
	if v.review != nil || v.reviewPin != nil {
		if v.review == nil || v.reviewPin == nil || v.delivery == nil || v.audit != nil {
			return false
		}
		inputs = append(inputs, inputSnapshot{file: v.review, limit: maxReviewBytes, private: true},
			inputSnapshot{file: v.reviewPin, limit: reviewPinBytes, private: true})
	}
	defer inputs.wipe()
	if !inputs.load() {
		return false
	}
	data, raw := inputs[0].data, inputs[1].data
	if v.delivery != nil {
		resolve := func() (capsule.IntegrityDeliveryGrant, error) {
			now, ok := inputs.recheck(v.now)
			uid := os.Geteuid()
			if !ok || os.Getuid() != uid {
				return capsule.IntegrityDeliveryGrant{}, capsule.ErrCapsule
			}
			return capsule.ResolveIntegrityDeliveryPermit(inputs[2].data, uid, now)
		}
		if v.audit != nil {
			return verifyRecorded(data, raw, resolve, v.audit)
		}
		if v.review != nil {
			return verifyRetainedReview(data, raw, inputs[2].data, inputs[3].data, inputs[4].data, resolve)
		}
		report, err := capsule.VerifyIntegrityDelivery(data, raw, resolve)
		return err == nil && report.Authentic && report.Redacted
	}
	var in trustedInputs
	if json.Unmarshal(raw, &in) != nil || in.Schema != trustedSchema {
		return false
	}
	// Exact re-encoding rejects aliases, duplicate keys, unknown fields,
	// alternative byte encodings and trailing whitespace at every depth.
	canonical, err := json.Marshal(in)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return false
	}

	start := v.now().UTC()
	report, err := capsule.VerifyIntegrity(data, in.Expected, in.Trust, start.Unix())
	if err != nil || !report.Authentic || !report.Redacted {
		return false
	}
	// Compare wall clocks even for a rollback within the same Unix second.
	end, ok := inputs.recheck(v.now)
	s := in.Trust.Snapshot
	return ok && !end.Before(start) && end.Unix() < min(in.Expected.ValidUntil, s.NotAfter, s.FreshUntil)
}
