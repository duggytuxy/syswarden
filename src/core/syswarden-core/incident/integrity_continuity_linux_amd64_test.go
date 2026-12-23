//go:build linux && amd64

package incident

import (
	"bytes"
	"os"
	"reflect"
	"strconv"
	"testing"
)

func fixtureRoot(t *testing.T, dir *os.File) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// Keep both objects. A later authorized replay can authenticate identical
// bytes but must not be used to salvage a disrupted private read.
func replacePublicationFile(t *testing.T, dir *os.File, name string) {
	t.Helper()
	root := fixtureRoot(t, dir)
	data, err := root.ReadFile(name)
	if err != nil || len(data) == 0 {
		t.Fatal("missing publication", err)
	}
	if err := root.Rename(name, "original"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, path := range []string{"original", name} {
			if got, err := root.ReadFile(path); err != nil || !bytes.Equal(got, data) {
				t.Error("review changed the evidence", err)
			}
		}
	})
}

func TestIntegrityProofJournalContinuity(t *testing.T) {
	for _, op := range []IntegrityOperation{SignRedacted, VerifyPrivate, DisplayPrivate} {
		stages := 3
		if op == DisplayPrivate {
			stages = 4
		}
		for _, suffix := range []string{"", ".checkpoint"} {
			for stage := 1; stage <= stages; stage++ {
				t.Run(string(op)+"/segment"+suffix+"/"+strconv.Itoa(stage), func(t *testing.T) {
					c := newProofExample(t, publishedReviewFixture(t))
					calls := 0
					next := func() (IntegrityPermit, error) {
						calls++
						if calls == stage {
							replacePublicationFile(t, c.publication.Directory, reviewSegmentName+suffix)
						}
						return c.permit(op)()
					}
					switch op {
					case SignRedacted:
						if data, err := c.publication.Sign(next, c.trust, c.signer); err != ErrIntegrityRead || data != nil {
							t.Fatal("released proof after replacement", err)
						}
					case VerifyPrivate:
						result, err := c.publication.Verify(c.wire, next, c.trust)
						denyIntegrityResult(t, result, err)
					case DisplayPrivate:
						denyIntegrityPage(t, c, func() (IntegrityPageGrant, error) {
							g := c.pageGrant()
							permit, err := next()
							g.Permit = permit
							return g, err
						})
					}
					if calls != stage {
						t.Fatal("unexpected authorization boundary", calls)
					}
					if _, err := c.verify(); err != nil {
						t.Fatal("fresh replay of identical evidence failed", err)
					}
				})
			}
		}
	}
}

func TestIntegrityHistoryJournalContinuity(t *testing.T) {
	before, after := publishedComparisons(t, func(filename string) error {
		return os.WriteFile(filename, []byte("changed"), 0600)
	})
	a, b := newProofExample(t, before), newProofExample(t, after)
	original := fixtureRoot(t, before.dir)
	// Use independent private copies. Rechecking only the current page or
	// only the first directory would miss a substitution on the other one.
	for _, tc := range []struct {
		name        string
		point, call int
		pair        bool
	}{
		{"later during first replay", 1, 3, false},
		{"first during later replay", 0, 7, false},
		{"first at final history grant", 0, 9, false},
		{"later at final pair grant", 1, 9, true},
	} {
		for _, suffix := range []string{"", ".checkpoint"} {
			t.Run(tc.name+"/segment"+suffix, func(t *testing.T) {
				points, grant := historySelection(a, b)
				grant.AllowEdges, grant.AllowTimeline = true, true
				copyDir := reviewDirectory(t)
				copyRoot := fixtureRoot(t, copyDir)
				for _, name := range []string{reviewSegmentName, reviewSegmentName + ".checkpoint"} {
					data, err := original.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					if err := copyRoot.WriteFile(name, data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				points[tc.point].Publication.Directory = copyDir
				current := func() (IntegrityHistoryGrant, error) { return grant, nil }
				if got, err := ReviewIntegrityHistory(points, current); err != nil || len(got.Reviews) != 2 {
					t.Fatal("valid selection refused", err)
				}
				calls := 0
				check := func() {
					calls++
					if calls == tc.call {
						replacePublicationFile(t, copyDir, reviewSegmentName+suffix)
					}
				}
				if tc.pair {
					got, err := CompareIntegrityPoints([2]IntegrityPoint(points), func() (IntegrityPairGrant, error) {
						check()
						return IntegrityPairGrant{AllowComparison: true, Pages: [2]IntegrityPageGrant(grant.Pages)}, nil
					})
					if err != ErrIntegrityRead || got != (IntegrityPair{}) {
						t.Fatal("pair released after replacement", err)
					}
				} else {
					got, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) {
						check()
						return current()
					})
					if err != ErrIntegrityRead || !reflect.DeepEqual(got, IntegrityHistory{}) {
						t.Fatal("history released after replacement", err)
					}
				}
				if calls != tc.call {
					t.Fatal("unexpected authority boundary", calls)
				}
			})
		}
	}
}
