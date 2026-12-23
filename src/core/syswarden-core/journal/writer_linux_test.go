package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

func TestVerifyWriterPosition(t *testing.T) {
	dir, _ := testDirectory(t)
	s := create(t, dir, Limits{MaxBytes: 1 << 20, MaxFrames: 1})
	if err := s.VerifyWriter(startCursor()); err != nil {
		t.Fatal(err)
	}
	first := appendEvent(t, s)
	counts := s.AppendAccounting()
	if err := s.VerifyWriter(startCursor()); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted a stale position", err)
	}
	if err := s.VerifyWriter(first.End); err != nil {
		t.Fatal("a full segment lost its acknowledged position", err)
	}
	freeze(t, s)
	if err := s.VerifyWriter(first.End); !errors.Is(err, ErrSealed) {
		t.Fatal("frozen writer remained active", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyWriter(first.End); !errors.Is(err, ErrClosed) || counts != s.AppendAccounting() {
		t.Fatal("closed writer or append accounting changed", err)
	}
}

func TestVerifyWriterReadsAcknowledgedBytes(t *testing.T) {
	for _, mode := range []string{"changed", "read error"} {
		t.Run(mode, func(t *testing.T) {
			dir, path := testDirectory(t)
			s := create(t, dir, testLimits())
			appendEvent(t, s)
			before := snapshot(t, s)
			file := s.file
			s.file = &faultFile{segmentFile: file, read: func(b []byte, off int64) (int, error) {
				if mode == "read error" {
					return 0, unix.EIO
				}
				n, err := file.ReadAt(b, off)
				if n > 0 {
					b[0] ^= 1
				}
				return n, err
			}}
			err := s.VerifyWriter(before.End)
			if !errors.Is(err, ErrChanged) || (mode == "read error" && !errors.Is(err, unix.EIO)) {
				t.Fatal("metadata alone authorized the writer", err)
			}
			s.file = file
			if err := s.VerifyWriter(before.End); !errors.Is(err, ErrCommitUncertain) ||
				s.AppendAccounting() != (AppendAccounting{Attempts: 1, Acknowledged: 1}) ||
				!bytes.Equal(readFile(t, filepath.Join(path, testName)), before.Data) {
				t.Fatal("failed verification retried or changed history", err)
			}
		})
	}
}

func TestWriterCheckpointCollisionBoundaries(t *testing.T) {
	pending, final := checkpointNames(testName)
	for _, name := range []string{pending, final} {
		for _, stage := range []string{"prefix", "sync", "readback"} {
			t.Run(name+"/"+stage, func(t *testing.T) {
				dir, path := testDirectory(t)
				s := create(t, dir, testLimits())
				appendEvent(t, s)
				before := snapshot(t, s)
				artifact := filepath.Join(path, name)
				collide := func() {
					if err := os.WriteFile(artifact, []byte("retained"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				file := s.file
				synced := false
				s.file = &faultFile{
					segmentFile: file,
					read: func(b []byte, off int64) (int, error) {
						n, err := file.ReadAt(b, off)
						if off == 0 && ((stage == "prefix" && !synced) || (stage == "readback" && synced)) {
							collide()
						}
						return n, err
					},
					sync: func() error {
						if err := file.Sync(); err != nil {
							return err
						}
						synced = true
						if stage == "sync" {
							collide()
						}
						return nil
					},
				}
				frame, _, err := contracts.EncodeEventJournalFrame(event(t), before.End)
				if err != nil {
					t.Fatal(err)
				}
				got, err := s.Append(before.End, event(t))
				if !errors.Is(err, ErrCheckpointCollision) || got != (Receipt{}) || s.receipt != before.Receipt {
					t.Fatal("competing publication acknowledged", err)
				}
				want := before.Data
				counts := AppendAccounting{Attempts: 2, Acknowledged: 1}
				if stage == "prefix" {
					counts.Unavailable++
					if synced || !errors.Is(err, ErrChanged) {
						t.Fatal("prefix collision reached the write", err)
					}
				} else {
					counts.Uncertain++
					want = append(want, frame...)
					if !synced || !errors.Is(err, ErrCommitUncertain) {
						t.Fatal("lost uncertainty after synchronization", err)
					}
				}
				if !errors.Is(s.VerifyWriter(before.End), ErrCommitUncertain) || s.AppendAccounting() != counts ||
					!bytes.Equal(readFile(t, filepath.Join(path, testName)), want) || string(readFile(t, artifact)) != "retained" {
					t.Fatal("competing evidence or write outcome changed")
				}
			})
		}
	}
}

func TestWriterPublicationLateCollision(t *testing.T) {
	for _, stage := range []string{"directory sync", "checkpoint close", "final replacement", "historical read"} {
		t.Run(stage, func(t *testing.T) {
			dir, path := testDirectory(t)
			s := create(t, dir, testLimits())
			appendEvent(t, s)
			prior := freeze(t, s)
			cp, sig, trust := signed(t, prior)
			bundle, err := encodeCheckpointBundle(cp, sig)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			pending, final := checkpointNames(testName)
			collide := func() error { return root.WriteFile(pending, []byte("disputed"), 0600) }
			ops := s.publicationOps()
			switch stage {
			case "directory sync":
				ops.syncDirectory = func() error { return errors.Join(collide(), s.directory.Sync()) }
			case "checkpoint close", "final replacement":
				createFile := ops.create
				ops.create = func(name string) (segmentFile, error) {
					file, err := createFile(name)
					if err != nil {
						return nil, err
					}
					return &faultFile{segmentFile: file, close: func() error {
						if err := file.Close(); err != nil {
							return err
						}
						if stage == "final replacement" {
							if err := root.Rename(final, "retained"); err != nil {
								return err
							}
							return root.WriteFile(final, bundle, 0600)
						}
						return collide()
					}}, nil
				}
			}
			pub, err := s.publishCheckpoint(cp, sig, trust, ops)
			if stage == "historical read" {
				if err != nil || pub.Next.Cursor != prior.End {
					t.Fatal("original publication failed", err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				reader, err := acquire(dir, testName, prior.Start, testLimits(), false)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = reader.Close() }()
				file := reader.file
				reader.file = &faultFile{segmentFile: file, read: func(b []byte, off int64) (int, error) {
					n, err := file.ReadAt(b, off)
					if off == 0 {
						err = errors.Join(err, collide())
					}
					return n, err
				}}
				if err := reader.readPublication(trust); !errors.Is(err, ErrCheckpointCollision) || reader.receipt.Frames != 0 {
					t.Fatal("historical read accepted a competing publication", err)
				}
			} else {
				want := ErrCheckpointCollision
				if stage == "final replacement" {
					want = ErrChanged
				}
				if pub != (Publication{}) || !errors.Is(err, ErrCommitUncertain) || !errors.Is(err, want) ||
					!errors.Is(s.VerifyWriter(prior.End), ErrCommitUncertain) {
					t.Fatal("late interference received a publication or reusable handle", err)
				}
			}
			if !bytes.Equal(readFile(t, filepath.Join(path, testName)), prior.Data) ||
				!bytes.Equal(readFile(t, filepath.Join(path, final)), bundle) {
				t.Fatal("original segment or checkpoint changed")
			}
			if stage == "final replacement" {
				if !bytes.Equal(readFile(t, filepath.Join(path, "retained")), bundle) {
					t.Fatal("displaced checkpoint lost")
				}
			} else if string(readFile(t, filepath.Join(path, pending))) != "disputed" {
				t.Fatal("competing entry lost")
			}
		})
	}
}
