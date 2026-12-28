package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func prepareReviewPair(t *testing.T) (*os.File, ComparePairGrant, [2][]byte) {
	t.Helper()
	dir, _ := testDirectory(t)
	anchors, _, _ := anchorFixture(t)
	s := create(t, dir, testLimits())
	g := ComparePairGrant{Schema: ComparePairSchema, From: 70, Until: 130}
	prior := initialAnchor()
	var receipts [2][]byte
	for i := range g.Publications {
		if i > 0 {
			next, err := CreateNextSegment(t.Context(), dir, otherName, g.Publications[:i], testLimits())
			if err != nil {
				t.Fatal(err)
			}
			s = next
		}
		appendEvent(t, s)
		entry := sealForRotation(t, s, prior)
		committed, err := anchors.CommitPublished(prior, dir, entry.Name, entry.Trust.Source.Authority, testLimits())
		if err != nil || committed != entry.Trust.ExpectedNext {
			t.Fatal("uncommitted test publication", err)
		}
		prior = committed
		g.Publications[i] = entry
		receipts[i], err = ExportPublishedSegment(dir, entry.Name, entry.Trust)
		if err != nil {
			t.Fatal(err)
		}
	}
	st, ok := reviewInput(dir, true)
	if !ok {
		t.Fatal("unavailable directory")
	}
	g.Device, g.Inode = st.Dev, st.Ino
	return dir, g, receipts
}

func pairBytes(t *testing.T, g ComparePairGrant) []byte {
	t.Helper()
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestJournalPairRequiresCanonicalAdjacentGrant(t *testing.T) {
	dir, g, receipts := prepareReviewPair(t)
	first, second := comparisonInputs(t, receipts[0]), comparisonInputs(t, receipts[1])
	accepts := func(wire []byte) bool {
		return ComparePublicationPair(dir, comparisonInputs(t, wire), first, second, reviewTime)
	}
	raw := pairBytes(t, g)
	if !accepts(raw) {
		t.Fatal("ordered, authenticated pair refused")
	}
	for name, edit := range map[string]func(*ComparePairGrant){
		"single":          func(x *ComparePairGrant) { x.Schema = CompareSchema },
		"delivery":        func(x *ComparePairGrant) { x.Schema = ReviewSchema },
		"other version":   func(x *ComparePairGrant) { x.Schema = "syswarden.journal-compare-pair.v2" },
		"other directory": func(x *ComparePairGrant) { x.Inode++ },
		"long":            func(x *ComparePairGrant) { x.Until++ },
		"wrong order":     func(x *ComparePairGrant) { x.Publications[0], x.Publications[1] = x.Publications[1], x.Publications[0] },
		"alias":           func(x *ComparePairGrant) { x.Publications[1].Name = x.Publications[0].Name },
		"same cursor other anchor": func(x *ComparePairGrant) {
			x.Publications[1].Trust.Source.Anchor.PreviousSHA256 = initialAnchor().PreviousSHA256
		},
		"other signer":        func(x *ComparePairGrant) { x.Publications[0].Trust.Source.Authority.KeyID = "changed" },
		"insufficient budget": func(x *ComparePairGrant) { x.Publications[1].Trust.MaxBytes = 1 },
		"uncommitted head":    func(x *ComparePairGrant) { x.Publications[1].Trust.ExpectedNext.NextSequence++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := g
			edit(&changed)
			if accepts(pairBytes(t, changed)) {
				t.Fatal("unapproved relationship accepted")
			}
		})
	}
	for _, data := range [][]byte{
		append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`{"Schema"`), []byte(`{"From":70,"Schema"`), 1),
		append(bytes.Clone(raw[:len(raw)-2]), []byte(",{}]}")...),
	} {
		if accepts(data) {
			t.Fatal("noncanonical or excess comparison inputs accepted")
		}
	}
}

func TestJournalPairNeedsTwoActualReceiptsAcrossRotation(t *testing.T) {
	dir, g, receipts := prepareReviewPair(t)
	grant := comparisonInputs(t, pairBytes(t, g))
	earlier, later := comparisonInputs(t, receipts[0]), comparisonInputs(t, receipts[1])
	if ComparePublicationPair(dir, grant, later, earlier, reviewTime) ||
		ComparePublicationPair(dir, grant, earlier, earlier, reviewTime) {
		t.Fatal("reordered or repeated receipt accepted")
	}
	for _, entry := range g.Publications {
		pending, _ := checkpointNames(entry.Name)
		fd, err := unix.Openat(int(dir.Fd()), pending, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
		if err != nil || unix.Close(fd) != nil {
			t.Fatal("cannot simulate interrupted checkpoint")
		}
		if ComparePublicationPair(dir, grant, earlier, later, reviewTime) {
			t.Fatal("comparison succeeded with a pending checkpoint")
		}
		if err := unix.Unlinkat(int(dir.Fd()), pending, 0); err != nil {
			t.Fatal("pending file changed or inaccessible", err)
		}
	}
	for i, entry := range g.Publications {
		if !ComparePublicationPair(dir, grant, earlier, later, reviewTime) {
			t.Fatal("could not reopen the pair")
		}
		actual, err := ExportPublishedSegment(dir, entry.Name, entry.Trust)
		if err != nil || !bytes.Equal(actual, receipts[i]) {
			t.Fatal("changed publication", err)
		}
	}
}

func TestJournalPairRechecksBothSealedInputsUnderExclusion(t *testing.T) {
	dir, g, receipts := prepareReviewPair(t)
	grant := comparisonInputs(t, pairBytes(t, g))
	for i := range receipts {
		files := [2]*os.File{comparisonInputs(t, receipts[0]), comparisonInputs(t, receipts[1])}
		original := files[i]
		for _, invalid := range []*os.File{nil, dir, authorityLaunchMemfdFixture(t, receipts[i], 0, false),
			authorityLaunchMemfdFixture(t, receipts[i], authorityLaunchSeals, true)} {
			files[i] = invalid
			if ComparePublicationPair(dir, grant, files[0], files[1], reviewTime) {
				t.Fatal("unsafe receipt transport accepted")
			}
		}
		files[i] = original
		calls := 0
		accepted := ComparePublicationPair(dir, grant, files[0], files[1], func() time.Time {
			calls++
			if calls == 2 {
				if lease, err := openDirectory(dir); lease != nil || !errors.Is(err, ErrLocked) {
					t.Fatal("lost the directory lease")
				}
				if _, err := original.Seek(1, io.SeekStart); err != nil {
					t.Fatal(err)
				}
			}
			return reviewTime()
		})
		if accepted || calls != 2 {
			t.Fatal("missing final descriptor check")
		}
	}
}

func TestJournalPairRechecksTimeAndEarlierPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, g, receipts := prepareReviewPair(t)
		grant := comparisonInputs(t, pairBytes(t, g))
		first, second := comparisonInputs(t, receipts[0]), comparisonInputs(t, receipts[1])
		for _, mode := range []string{"elapsed", "deadline", "rollback", "earlier file"} {
			calls := 0
			accepted := ComparePublicationPair(dir, grant, first, second, func() time.Time {
				calls++
				if calls == 2 {
					switch mode {
					case "elapsed":
						time.Sleep(time.Second)
						return time.Unix(g.Until-1, 0)
					case "deadline":
						return time.Unix(g.Until, 0)
					case "rollback":
						return reviewTime().Add(-1)
					case "earlier file":
						fd, err := unix.Openat(int(dir.Fd()), testName, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
						if err != nil {
							t.Fatal(err)
						}
						n, err := unix.Write(fd, []byte{0xff})
						if closeErr := unix.Close(fd); err != nil || n != 1 || closeErr != nil {
							t.Fatal(err, closeErr)
						}
					}
				}
				return reviewTime()
			})
			if accepted || calls != 2 {
				t.Fatal("changed source or expired authority", mode, calls)
			}
		}
	})
}
