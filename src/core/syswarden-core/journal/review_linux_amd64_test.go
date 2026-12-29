package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

func prepareReview(t *testing.T) (*os.File, ReviewGrant, []byte) {
	t.Helper()
	dir, _ := testDirectory(t)
	_, trust := exportSource(t, dir, 2)
	receipt, err := ExportPublishedSegment(dir, testName, trust)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := reviewInput(dir, true)
	if !ok {
		t.Fatal("directory not private")
	}
	return dir, ReviewGrant{ReviewSchema, st.Dev, st.Ino, testName, 70, 130, trust}, receipt
}

func reviewBytes(t *testing.T, g ReviewGrant) []byte {
	t.Helper()
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func captureReview(t *testing.T, dir, grant *os.File, clock func() time.Time, want []byte) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ok := ReviewPublication(dir, grant, w, clock)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || ok != (want != nil) || !bytes.Equal(got, want) {
		t.Fatalf("receipt result %v, got %d bytes, wanted %d: %v", ok, len(got), len(want), err)
	}
}

func reviewTime() time.Time { return time.Unix(100, 0) }

func TestReviewPublicationRequiresIndependentAuthority(t *testing.T) {
	dir, g, _ := prepareReview(t)
	for name, edit := range map[string]func(*ReviewGrant){
		"schema":          func(g *ReviewGrant) { g.Schema = "syswarden.journal-export.v1" },
		"other directory": func(g *ReviewGrant) { g.Inode++ },
		"other device":    func(g *ReviewGrant) { g.Device++ },
		"other epoch":     func(g *ReviewGrant) { g.Trust.Source.Anchor.Cursor.Identity.Epoch = "new" },
		"wrong key":       func(g *ReviewGrant) { g.Trust.Source.Authority.KeyID = "replaced" },
		"moved head":      func(g *ReviewGrant) { g.Trust.ExpectedNext.Cursor.NextSequence++ },
		"path":            func(g *ReviewGrant) { g.Segment = "../" + testName },
		"expired":         func(g *ReviewGrant) { g.Until = 100 },
		"long":            func(g *ReviewGrant) { g.Until++ },
		"early":           func(g *ReviewGrant) { g.From = 101 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := g
			edit(&changed)
			captureReview(t, dir, authorityLaunchMemfdFixture(t, reviewBytes(t, changed), authorityLaunchSeals, false), reviewTime, nil)
		})
	}
}

func TestReviewPublicationRequiresCanonicalGrant(t *testing.T) {
	dir, g, _ := prepareReview(t)
	b := reviewBytes(t, g)
	for _, wire := range [][]byte{
		append(bytes.Clone(b), '\n'), append([]byte(`{"From":70,`), b[1:]...),
		append([]byte(`{"Extra":0,`), b[1:]...), b[:len(b)-1],
		bytes.Replace(b, []byte(`"Device"`), []byte(`"device"`), 1),
		bytes.Repeat([]byte{' '}, 8193),
	} {
		captureReview(t, dir, authorityLaunchMemfdFixture(t, wire, authorityLaunchSeals, false), reviewTime, nil)
	}
}

func TestReviewPublicationReopensWithoutAdvancing(t *testing.T) {
	dir, g, want := prepareReview(t)
	input := authorityLaunchMemfdFixture(t, reviewBytes(t, g), authorityLaunchSeals, false)
	for range 2 {
		captureReview(t, dir, input, reviewTime, want)
		if pos, err := input.Seek(0, io.SeekCurrent); err != nil || pos != 0 {
			t.Fatal("grant offset moved")
		}
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	captureReview(t, dir, input, reviewTime, nil)
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	captureReview(t, dir, input, reviewTime, want)
}

func TestReviewPublicationRejectsLateOrUnsafeDelivery(t *testing.T) {
	dir, g, want := prepareReview(t)
	b := reviewBytes(t, g)
	for _, input := range []*os.File{authorityLaunchMemfdFixture(t, b, authorityLaunchSeals, true), authorityLaunchMemfdFixture(t, b, unix.F_SEAL_WRITE, false)} {
		captureReview(t, dir, input, reviewTime, nil)
	}
	input := authorityLaunchMemfdFixture(t, b, authorityLaunchSeals, false)
	if ReviewPublication(dir, input, dir, reviewTime) || ReviewPublication(dir, input, input, reviewTime) {
		t.Fatal("accepted a non-pipe destination")
	}
	for _, finish := range []int64{99, 130} {
		calls := 0
		captureReview(t, dir, input, func() time.Time {
			calls++
			if calls == 1 {
				return reviewTime()
			}
			return time.Unix(finish, 0)
		}, nil)
		if calls != 2 {
			t.Fatal("authorization failed before delivery check")
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err = w.Write([]byte("reserved")); err != nil {
		t.Fatal(err)
	}
	if ReviewPublication(dir, input, w, reviewTime) {
		t.Fatal("mixed receipt with existing data")
	}
	captureReview(t, dir, input, reviewTime, want)
}

func TestReviewReceiptVerifiesAgainstOriginalPublication(t *testing.T) {
	dir, g, _ := prepareReview(t)
	input := authorityLaunchMemfdFixture(t, reviewBytes(t, g), authorityLaunchSeals, false)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ok := ReviewPublication(dir, input, w, reviewTime)
	if err = w.Close(); err != nil || !ok {
		t.Fatal("missing receipt", err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	original, err := ReadPublishedWindow(dir, g.Segment, g.Trust)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(receipt []byte) error {
		return contracts.VerifyJournalExport(receipt, original.Data, original.Checkpoint, original.Signature, g.Trust)
	}
	if err = verify(b); err != nil {
		t.Fatal(err)
	}
	if verify(append(bytes.Clone(b), '\n')) == nil {
		t.Fatal("accepted rewritten receipt")
	}
	original.Data[len(original.Data)-1] ^= 1
	if verify(b) == nil {
		t.Fatal("accepted substituted segment")
	}
}

func TestReviewPublicationRejectsLateInPlaceChanges(t *testing.T) {
	_, checkpoint := checkpointNames(testName)
	for _, name := range []string{testName, checkpoint} {
		t.Run(name, func(t *testing.T) {
			dir, g, _ := prepareReview(t)
			input := authorityLaunchMemfdFixture(t, reviewBytes(t, g), authorityLaunchSeals, false)
			calls := 0
			captureReview(t, dir, input, func() time.Time {
				calls++
				if calls == 2 {
					fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
					if err != nil {
						t.Fatal(err)
					}
					n, err := unix.Write(fd, []byte{0})
					closeErr := unix.Close(fd)
					if err != nil || n != 1 || closeErr != nil {
						t.Fatalf("fixture update: %v, %v", err, closeErr)
					}
				}
				return reviewTime()
			}, nil)
			if calls != 2 {
				t.Fatal("review did not reach the delivery check")
			}
		})
	}
}

func TestReviewHoldsWriterExclusionUntilHandoff(t *testing.T) {
	dir, g, want := prepareReview(t)
	input := authorityLaunchMemfdFixture(t, reviewBytes(t, g), authorityLaunchSeals, false)
	for _, accepted := range []bool{false, true} {
		calls := 0
		expected := want
		if !accepted {
			expected = nil
		}
		captureReview(t, dir, input, func() time.Time {
			calls++
			if calls == 2 {
				if lease, err := openDirectory(dir); !errors.Is(err, ErrLocked) {
					if lease != nil {
						_ = lease.Close()
					}
					t.Fatal("competing lease during final review", err)
				}
				if !accepted {
					return time.Unix(g.Until, 0)
				}
			}
			return reviewTime()
		}, expected)
		after, err := ExportPublishedSegment(dir, g.Segment, g.Trust)
		if calls != 2 || err != nil || !bytes.Equal(after, want) {
			t.Fatal("review leaked a lock or changed the publication", err)
		}
	}
}

func comparisonInputs(t *testing.T, data []byte) *os.File {
	t.Helper()
	return authorityLaunchMemfdFixture(t, data, authorityLaunchSeals, false)
}

func TestJournalComparisonSeparatesReadPermissions(t *testing.T) {
	dir, g, raw := prepareReview(t)
	receipt := comparisonInputs(t, raw)
	export := comparisonInputs(t, reviewBytes(t, g))
	if ComparePublication(dir, export, receipt, reviewTime) {
		t.Fatal("export grant also authorized comparison")
	}
	g.Schema = CompareSchema
	grant := comparisonInputs(t, reviewBytes(t, g))
	captureReview(t, dir, grant, reviewTime, nil)
	if !ComparePublication(dir, grant, receipt, reviewTime) {
		t.Fatal("valid comparison refused")
	}
	g.Trust.ExpectedNext.Cursor.NextSequence++
	if ComparePublication(dir, comparisonInputs(t, reviewBytes(t, g)), receipt, reviewTime) {
		t.Fatal("replaced independent anchor accepted")
	}
}

func TestJournalComparisonRequiresExactEncoding(t *testing.T) {
	dir, g, raw := prepareReview(t)
	g.Schema = CompareSchema
	wire := reviewBytes(t, g)
	grant := comparisonInputs(t, wire)
	receipt := comparisonInputs(t, raw)
	for _, b := range [][]byte{
		[]byte("null"), bytes.Repeat([]byte{' '}, contracts.MaxJournalExportBytes+1),
		raw[:len(raw)-1], append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte("unknown"), []byte("trusted"), 1),
	} {
		if bytes.Equal(raw, b) || ComparePublication(dir, grant, comparisonInputs(t, b), reviewTime) {
			t.Fatal("accepted noncanonical or changed receipt")
		}
	}
	for _, b := range [][]byte{append(bytes.Clone(wire), ' '), append([]byte(`{"Device":0,`), wire[1:]...)} {
		if ComparePublication(dir, comparisonInputs(t, b), receipt, reviewTime) {
			t.Fatal("accepted ambiguous or rewritten grant")
		}
	}
}

func TestJournalComparisonReopensWithoutRepair(t *testing.T) {
	dir, g, raw := prepareReview(t)
	g.Schema = CompareSchema
	grant, receipt := comparisonInputs(t, reviewBytes(t, g)), comparisonInputs(t, raw)
	pending, _ := checkpointNames(g.Segment)
	// Model an unresolved checkpoint left by an interrupted publisher.
	fd, err := unix.Openat(int(dir.Fd()), pending, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil || unix.Close(fd) != nil {
		t.Fatal("cannot create pending checkpoint")
	}
	if ComparePublication(dir, grant, receipt, reviewTime) {
		t.Fatal("accepted a publication during recovery")
	}
	// Only the fixture owner resolves the pending file.
	if err := unix.Unlinkat(int(dir.Fd()), pending, 0); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !ComparePublication(dir, grant, receipt, reviewTime) {
			t.Fatal("comparison changed continuity or left a lease")
		}
	}
	after, err := ExportPublishedSegment(dir, g.Segment, g.Trust)
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatal("historical comparison modified the committed evidence")
	}
}

func TestJournalComparisonRechecksSealedDescriptor(t *testing.T) {
	dir, g, raw := prepareReview(t)
	g.Schema = CompareSchema
	grant := comparisonInputs(t, reviewBytes(t, g))
	for _, input := range []*os.File{nil, grant, dir,
		authorityLaunchMemfdFixture(t, raw, 0, false),
		authorityLaunchMemfdFixture(t, raw, authorityLaunchSeals, true)} {
		if ComparePublication(dir, grant, input, reviewTime) {
			t.Fatal("accepted unsafe receipt transport")
		}
	}
	receipt := comparisonInputs(t, raw)
	calls := 0
	if ComparePublication(dir, grant, receipt, func() time.Time {
		calls++
		if calls == 2 {
			if _, err := receipt.Seek(1, io.SeekStart); err != nil {
				t.Fatal(err)
			}
		}
		return reviewTime()
	}) || calls != 2 {
		t.Fatal("missing final receipt descriptor check")
	}
	if _, err := receipt.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	calls = 0
	if ComparePublication(dir, grant, receipt, func() time.Time {
		calls++
		if calls == 2 {
			return time.Unix(g.Until, 0)
		}
		return reviewTime()
	}) || calls != 2 {
		t.Fatal("accepted comparison at the exclusive deadline")
	}
}

func TestReviewPublicationIncludesFinalClockDelay(t *testing.T) {
	dir, g, raw := prepareReview(t)
	for _, role := range []string{ReviewSchema, CompareSchema} {
		t.Run(role, func(t *testing.T) {
			g.Schema = role
			grant := comparisonInputs(t, reviewBytes(t, g))
			sealed := comparisonInputs(t, raw)
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				now := func() time.Time {
					calls++
					if calls == 1 {
						return reviewTime()
					}
					time.Sleep(time.Second)
					return time.Unix(g.Until-1, 0)
				}
				if role == ReviewSchema {
					captureReview(t, dir, grant, now, nil)
				} else if ComparePublication(dir, grant, sealed, now) {
					t.Fatal("comparison outlived its final time budget")
				}
				if calls != 2 {
					t.Fatal("did not reach the final sample")
				}
			})
		})
	}
}
