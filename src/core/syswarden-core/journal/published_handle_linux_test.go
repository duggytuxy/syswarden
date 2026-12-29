package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	contracts "syswarden-core/contracts/v5"
)

func TestPublishedHandleRequiresOriginalPair(t *testing.T) {
	for _, mode := range []string{"publisher", "reader"} {
		for _, change := range []string{"pending", "replacement", "altered", "missing"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				dir, path := testDirectory(t)
				s := create(t, dir, testLimits())
				appendEvent(t, s)
				prior := freeze(t, s)
				cp, sig, trust := signed(t, prior)
				if _, err := s.PublishCheckpoint(cp, sig, trust); err != nil {
					t.Fatal(err)
				}
				if mode == "reader" {
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					var err error
					s, err = OpenPublishedSegment(dir, testName, trust, testLimits())
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = s.Close() }()
				}
				if got := snapshot(t, s); got.Receipt != prior.Receipt || !bytes.Equal(got.Data, prior.Data) {
					t.Fatal("snapshot changed after publication")
				}
				root, err := os.OpenRoot(path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				pending, final := checkpointNames(testName)
				data, err := root.ReadFile(final)
				if err != nil {
					t.Fatal(err)
				}
				switch change {
				case "pending":
					err = root.WriteFile(pending, []byte("disputed"), 0600)
				case "replacement", "missing":
					if err = root.Rename(final, "retained"); err == nil && change == "replacement" {
						err = root.WriteFile(final, data, 0600)
					}
				case "altered":
					data[len(data)-1] ^= 1
					err = root.WriteFile(final, data, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				before := adversarialSnapshot(t, []string{path})
				got, err := s.Snapshot()
				if err == nil || got.Data != nil || got.Receipt != (Receipt{}) {
					t.Fatal("released bytes after loss of the original checkpoint")
				}
				if retry, err := s.Freeze(prior.End); !errors.Is(err, ErrCommitUncertain) || retry.Data != nil {
					t.Fatal("failed snapshot remained reusable", err)
				}
				requireAdversarialSnapshot(t, before, []string{path})
			})
		}
	}
}

func TestPublishedHandleStopsLateAnchorCommit(t *testing.T) {
	for _, stage := range []string{"after open", "during segment sync", "during anchor sync"} {
		t.Run(stage, func(t *testing.T) {
			a, anchors, path := anchorFixture(t)
			dir, journalPath, publication, key := publishForAnchor(t, initialAnchor(), 1)
			ledger := readFile(t, filepath.Join(path, anchorName))
			root, err := os.OpenRoot(dir.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			_, final := checkpointNames(testName)
			bundle, err := root.ReadFile(final)
			if err != nil {
				t.Fatal(err)
			}
			swap := func() {
				if err := root.Rename(final, "retained"); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(final, bundle, 0600); err != nil {
					t.Fatal(err)
				}
			}
			open := func(d *os.File, n string, c contracts.JournalCheckpointContext, l Limits) (*Segment, error) {
				s, err := OpenPublishedSegment(d, n, c, l)
				if err != nil {
					return nil, err
				}
				switch stage {
				case "after open":
					swap()
				case "during segment sync":
					file := s.file
					s.file = &faultFile{segmentFile: file, sync: func() error { swap(); return file.Sync() }}
				case "during anchor sync":
					file := a.file
					a.file = &faultFile{segmentFile: file, sync: func() error { swap(); return file.Sync() }}
				}
				return s, nil
			}
			next, err := a.commitPublished(initialAnchor(), dir, testName, key, testLimits(), open)
			if !errors.Is(err, ErrCommitUncertain) || (!errors.Is(err, ErrChanged) && !errors.Is(err, ErrUnsafeStorage)) || next != (contracts.JournalCheckpointAnchor{}) {
				t.Fatal("late replacement yielded an anchor", err)
			}
			after := readFile(t, filepath.Join(path, anchorName))
			if !bytes.HasPrefix(after, ledger) || (len(after) > len(ledger)) != (stage == "during anchor sync") {
				t.Fatal("unexpected anchor write or repair")
			}
			for _, name := range []string{final, "retained"} {
				if got, err := root.ReadFile(name); err != nil || !bytes.Equal(got, bundle) {
					t.Fatal("checkpoint bytes lost", err)
				}
			}
			if got, err := a.Current(); !errors.Is(err, ErrCommitUncertain) || got != (contracts.JournalCheckpointAnchor{}) {
				t.Fatal("uncertain anchor remained usable", err)
			}
			if stage != "during anchor sync" {
				return
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			if reopened, err := OpenAnchorStore(anchors, initialAnchor(), initialAnchor()); reopened != nil || !errors.Is(err, ErrAnchorConflict) {
				t.Fatal("ordinary restart accepted the unacknowledged tail", err)
			}
			f := recoveryFixture{
				anchor: anchors, journal: dir, anchorPath: path, journalPath: journalPath,
				expected: initialAnchor(), next: publication.Next, authority: key,
			}
			before := f.bytes(t)
			plan := f.plan(t)
			// Restoring the original checkpoint still changes the file
			// reviewed after restart. Retain both copies for inspection.
			if err := root.Rename(final, "reviewed"); err != nil {
				t.Fatal(err)
			}
			if err := root.Rename("retained", final); err != nil {
				t.Fatal(err)
			}
			if got, err := f.apply(plan.SHA256); !errors.Is(err, ErrRecoveryApproval) || got != (contracts.JournalCheckpointAnchor{}) {
				t.Fatal("recovery accepted a superseded review", err)
			}
			fresh := f.plan(t)
			if got, err := f.apply(fresh.SHA256); err != nil || got != publication.Next {
				t.Fatal("fresh review failed to recover the complete tail", err)
			}
			resumed, err := OpenAnchorStore(anchors, initialAnchor(), publication.Next)
			if err != nil {
				t.Fatal(err)
			}
			if err := resumed.Close(); err != nil {
				t.Fatal(err)
			}
			requireSameRecoveryBytes(t, before, f.bytes(t))
			if !bytes.Equal(after, before[0]) {
				t.Fatal("closing or reopening changed the uncertain ledger")
			}
		})
	}
}

func TestPublishedHandleRequiresSameCustodyCheckpoint(t *testing.T) {
	f, b := custodyFixture(t, 1)
	before := f.bytes(t)
	root, err := os.OpenRoot(f.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	_, final := checkpointNames(testName)
	b.hook = func(stage string) {
		if stage != "prepare-after" {
			return
		}
		if err := root.Rename(final, "retained"); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(final, before[2], 0600); err != nil {
			t.Fatal(err)
		}
	}
	next, err := custodyCommit(f, b)
	requireNoCustodyResult(t, next, err)
	if !errors.Is(err, ErrCommitUncertain) || b.state.Pending == (CustodyIntent{}) || b.finishes != 0 || b.state.Head != f.expected {
		t.Fatal("custody advanced over a replacement", err)
	}
	requireSameRecoveryBytes(t, before, f.bytes(t))
	if saved, err := root.ReadFile("retained"); err != nil || !bytes.Equal(saved, before[2]) {
		t.Fatal("original checkpoint changed", err)
	}
}

// These fixture-owner changes model loss of custody while a reader is
// open. They do not require or imply access by the unprivileged probe.
func TestPublishedHandleStopsAfterAccessChange(t *testing.T) {
	for _, change := range []string{"group read", "hard link", "symbolic link", "directory access", "pending link"} {
		t.Run(change, func(t *testing.T) {
			dir, path := testDirectory(t)
			_, trust := exportSource(t, dir, 1)
			s, err := OpenPublishedSegment(dir, testName, trust.Source, testLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			pending, final := checkpointNames(testName)
			switch change {
			case "group read":
				err = root.Chmod(final, 0640) // #nosec G302 -- [0640] This mode grants group read on the published checkpoint so freezing the handle must withhold journal data.
			case "hard link":
				err = root.Link(final, "alias")
			case "symbolic link":
				if err = root.Rename(final, "retained"); err == nil {
					err = root.Symlink("retained", final)
				}
			case "directory access":
				err = root.Chmod(".", 0750) // #nosec G302 -- [0750] This mode adds group access to the private journal directory so freezing the handle must withhold journal data.
			case "pending link":
				err = root.Symlink(final, pending)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := adversarialSnapshot(t, []string{path})
			if got, err := s.Freeze(s.receipt.End); err == nil || got.Receipt != (Receipt{}) || got.Data != nil {
				t.Fatal("lost access boundary released journal data")
			}
			requireAdversarialSnapshot(t, before, []string{path})
		})
	}
}
