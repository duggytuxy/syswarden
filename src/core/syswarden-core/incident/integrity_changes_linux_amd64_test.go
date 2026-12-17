package incident

import (
	"bytes"
	"os"
	"slices"
	"strconv"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
)

func TestIntegrityChangesAfterRestart(t *testing.T) {
	// Allocate the new inode before replacing the old one so the filesystem
	// cannot reuse the original inode number.
	replace := func(contents string, mode os.FileMode) func(string) error {
		return func(filename string) error {
			next := filename + ".next"
			if err := os.WriteFile(next, []byte(contents), 0600); err != nil {
				return err
			}
			if err := os.Chmod(next, mode); err != nil {
				return err
			}
			return os.Rename(next, filename)
		}
	}
	other := publishedReviewFixture(t).evidence
	for _, tc := range []struct {
		name   string
		change func(string) error
		want   integrity.Change
	}{
		{"mode only", func(name string) error { return os.Chmod(name, 0400) }, integrity.Change{Metadata: true}},
		{"deleted", os.Remove, integrity.Change{Missing: true}},
		{"renamed away", func(name string) error { return os.Rename(name, name+".moved") }, integrity.Change{Missing: true}},
		{"identical replacement", replace("original", 0600), integrity.Change{Replaced: true}},
		{"same size content and mode", func(name string) error {
			if err := os.WriteFile(name, []byte("modified"), 0600); err != nil {
				return err
			}
			return os.Chmod(name, 0400)
		}, integrity.Change{Content: true, Metadata: true}},
		{"replacement with content and mode changes", replace("modified", 0400), integrity.Change{Replaced: true, Content: true, Metadata: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := publishedChangeFixture(t, tc.change)
			if !slices.Equal(f.changes, []integrity.Change{tc.want}) {
				t.Fatal("unexpected restart comparison", f.changes)
			}
			raw, err := f.review()
			if err != nil {
				t.Fatal(err)
			}
			count := func(changed bool) int {
				if changed {
					return 1
				}
				return 0
			}
			id := f.plan.Trust.Source.Anchor.Cursor.Identity
			scanOnly := count(tc.want.Missing)
			sequence := uint64(6)
			if tc.want.Missing {
				sequence++
			}
			want, err := v5.EncodeIntegrityReview(v5.IntegrityReview{
				IncidentSHA256:  reviewDigest("incident", id.ClusterID, id.NodeID, id.Epoch, f.plan.Expected[0].IncidentID),
				SelectionSHA256: f.access.SelectionSHA256, Sequence: sequence, Manager: "unknown",
				Files: 1, Changed: 1, Missing: count(tc.want.Missing), Replaced: count(tc.want.Replaced),
				Content: count(tc.want.Content), Metadata: count(tc.want.Metadata), Stale: 2, ScanOnly: scanOnly,
				Supporting: 1, Contradicting: 1, Hypotheses: 1, Unresolved: 2, MissingClaims: 1, MissingSources: 1,
			})
			if err != nil || !bytes.Equal(raw, want) {
				t.Fatal("historical review changed counts, attribution or incident context", err)
			}

			verify := func(candidate reviewFixture) error {
				return VerifyIntegrityReview(raw, candidate.dir, reviewSegmentName, candidate.access, candidate.plan, candidate.evidence)
			}
			reject := func(candidate reviewFixture) {
				t.Helper()
				if got, err := candidate.review(); err == nil || got != nil || verify(candidate) == nil {
					t.Fatal("substituted evidence accepted")
				}
			}
			altered := f
			if tc.want.Missing {
				// A missing entry has only a path. Substitute a complete row.
				altered.evidence.Files = other.Files
			} else {
				altered.evidence.Files = slices.Clone(f.evidence.Files)
				altered.evidence.Files[0].Mode = strconv.Itoa(0500)
			}
			reject(altered)
			altered = f
			altered.evidence.Approval = other.Approval
			reject(altered)
			if err := verify(f); err != nil {
				t.Fatal("original evidence no longer verifies", err)
			}
		})
	}
}
