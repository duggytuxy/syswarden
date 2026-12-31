package main

import (
	"encoding/binary"
	"io"
	"math"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Install an extended ACL with no additional permissions on one synthetic
// private file. The owner bits and the empty group mask must stay the same.
func maskedReviewACL(t *testing.T, file *os.File) {
	t.Helper()
	before, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var owner uint16
	switch before.Mode().Perm() {
	case 0400:
		owner = 4
	case 0600:
		owner = 6
	default:
		t.Fatal("expected an owner-only private input")
	}
	raw := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range []struct {
		tag, access uint16
		id          uint32
	}{
		{1, owner, math.MaxUint32}, {4, 0, math.MaxUint32},
		{16, 0, math.MaxUint32}, {32, 0, math.MaxUint32},
	} {
		raw = binary.LittleEndian.AppendUint16(raw, entry.tag)
		raw = binary.LittleEndian.AppendUint16(raw, entry.access)
		raw = binary.LittleEndian.AppendUint32(raw, entry.id)
	}
	const key = "system.posix_acl_access"
	fd := int(file.Fd())
	if err := unix.Fsetxattr(fd, key, raw, 0); err != nil {
		t.Fatal("a POSIX ACL test filesystem is required", err)
	}
	if n, err := unix.Fgetxattr(fd, key, nil); err != nil || n != len(raw) {
		t.Fatal("missing extended ACL", err)
	}
	if after, err := file.Stat(); err != nil || after.Mode() != before.Mode() {
		t.Fatal("the test ACL changed the file mode", err)
	}
}

func TestIntegrityVerifierHoldsEveryPrivateReviewInput(t *testing.T) {
	for _, role := range []string{"trust", "permit", "review", "pin"} {
		t.Run(role, func(t *testing.T) {
			v, _ := recordedFixture(t, 120)
			file := map[string]*os.File{"trust": v.trusted, "permit": v.delivery, "review": v.review, "pin": v.reviewPin}[role]
			if !v.verify() {
				t.Fatal("failed positive control")
			}
			clock, calls := v.now, 0
			v.now = func() time.Time {
				calls++
				if calls == 2 {
					if _, err := file.Seek(1, io.SeekStart); err != nil {
						t.Fatal(err)
					}
				}
				return clock()
			}
			if v.verify() || calls != 2 {
				t.Fatal("missed a late descriptor offset change")
			}
			if _, err := file.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			v.now = clock
			if !v.verify() {
				t.Fatal("failed positive control after restoring offset")
			}
			maskedReviewACL(t, file)
			if v.verify() {
				t.Fatal("accepted a private input with an extended ACL")
			}
		})
	}
	for _, role := range []string{"review", "pin"} {
		t.Run(role+" aliases", func(t *testing.T) {
			v, _ := recordedFixture(t, 120)
			file := v.review
			if role == "pin" {
				file = v.reviewPin
			}
			out, err := os.OpenFile(file.Name(), os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = out.Close() }()
			if v.write(out, failure) || v.write(out, reviewSuccess) || !v.verify() {
				t.Fatal("a diagnostic or result could modify a private input")
			}
			if err := os.Link(file.Name(), file.Name()+".another"); err != nil {
				t.Fatal(err)
			}
			if v.verify() {
				t.Fatal("accepted a multiply linked private input")
			}
		})
	}
}
