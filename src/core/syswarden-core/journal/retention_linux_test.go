package journal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

func TestRotationCapacityAccountsForPublicationAndPendingCopy(t *testing.T) {
	dir, path, _, authority := publishForAnchor(t, initialAnchor(), 1)
	pending, final := checkpointNames(testName)
	bundle := readFile(t, filepath.Join(path, final))
	blocks := func(name string) int64 {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			t.Fatal(err)
		}
		return st.Blocks * 512
	}
	got, err := InspectRotationCapacity(dir, testLimits())
	if err != nil || got.RecoveryRequired || got.Segments != 1 || got.Checkpoints != 1 || got.Pending != 0 ||
		got.SegmentBytes != blocks(testName) || got.MetadataBytes != blocks(".")+blocks(final) {
		t.Fatal("inconsistent published allocation", got, err)
	}

	// A temporary copy consumes space even when a final checkpoint exists.
	if err = os.WriteFile(filepath.Join(path, pending), bundle, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err = InspectRotationCapacity(dir, testLimits())
		if err != nil || !got.RecoveryRequired || got.Pending != 1 || got.Checkpoints != 1 ||
			got.MetadataBytes != blocks(".")+blocks(final)+blocks(pending) {
			t.Fatal("pending bytes omitted or silently accepted", got, err)
		}
	}
	ctx := contracts.JournalCheckpointContext{Anchor: initialAnchor(), Authority: authority}
	if opened, err := OpenPublishedSegment(dir, testName, ctx, testLimits()); opened != nil || !errors.Is(err, ErrCheckpointCollision) {
		t.Fatal("inspection displaced the pending publication", err)
	}
	for _, name := range []string{final, pending} {
		if !bytes.Equal(bundle, readFile(t, filepath.Join(path, name))) {
			t.Fatal("inspection changed a publication")
		}
	}
}

func TestRotationCapacityRequiresRecoveryForIncompletePublications(t *testing.T) {
	for _, kind := range []string{"orphan", "no-checkpoint", "pending", "torn-checkpoint", "size-mismatch"} {
		t.Run(kind, func(t *testing.T) {
			dir, path, _, _ := publishForAnchor(t, initialAnchor(), 1)
			pending, final := checkpointNames(testName)
			var err error
			switch kind {
			case "orphan":
				err = os.Remove(filepath.Join(path, testName))
			case "no-checkpoint":
				err = os.Remove(filepath.Join(path, final))
			case "pending":
				err = os.Rename(filepath.Join(path, final), filepath.Join(path, pending))
			case "torn-checkpoint":
				err = os.Truncate(filepath.Join(path, final), 4)
			case "size-mismatch":
				err = os.Truncate(filepath.Join(path, testName), 2)
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := InspectRotationCapacity(dir, testLimits())
			if err != nil || !got.RecoveryRequired {
				t.Fatal("incomplete publication went unreported", got, err)
			}
		})
	}
}

func TestRotationCapacityRejectsUnsafeInventory(t *testing.T) {
	for _, kind := range []string{"unknown", "symlink", "hard-link", "permissions", "fifo", "oversized-segment", "oversized-pending"} {
		t.Run(kind, func(t *testing.T) {
			dir, path, _, _ := publishForAnchor(t, initialAnchor(), 1)
			other := filepath.Join(path, otherName)
			var err error
			switch kind {
			case "unknown":
				err = os.WriteFile(other+".pending", nil, 0600)
			case "symlink":
				err = os.Symlink(testName, other)
			case "hard-link":
				err = os.Link(filepath.Join(path, testName), other)
			case "permissions":
				err = chmodFixture(filepath.Join(path, testName), 0644)
			case "fifo":
				err = unix.Mkfifo(other, 0600)
			case "oversized-segment":
				err = os.Truncate(filepath.Join(path, testName), contracts.MaxJournalScanBytes+1)
			case "oversized-pending":
				pending, _ := checkpointNames(otherName)
				err = os.WriteFile(filepath.Join(path, pending), make([]byte, maxCheckpointBundleBytes+1), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := InspectRotationCapacity(dir, testLimits()); !errors.Is(err, ErrUnsafeStorage) || got != (RotationCapacity{}) {
				t.Fatal("unsafe inventory exposed a usable subtotal", got, err)
			}
		})
	}
}

func TestRotationCapacityLimitsAndWriterExclusion(t *testing.T) {
	dir, path := testDirectory(t)
	for _, invalid := range []Limits{{}, {MaxBytes: 1, MaxFrames: contracts.MaxJournalScanFrames + 1}, {MaxBytes: contracts.MaxJournalScanBytes + 1, MaxFrames: 1}} {
		if _, err := InspectRotationCapacity(dir, invalid); !errors.Is(err, ErrInvalidOptions) {
			t.Fatal("invalid reservation", err)
		}
	}
	s := create(t, dir, testLimits())
	if got, err := InspectRotationCapacity(dir, testLimits()); !errors.Is(err, ErrLocked) || got != (RotationCapacity{}) {
		t.Fatal("shared an active writer lock", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= rotationEntries; n++ {
		name := fmt.Sprintf("segment-%032x.swj", n)
		if err := os.WriteFile(filepath.Join(path, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if n+1 == rotationSegments {
			got, err := InspectRotationCapacity(dir, testLimits())
			if err != nil || !got.Pressure || !got.RecoveryRequired || got.Segments != rotationSegments {
				t.Fatal("saturated and incomplete directory", got, err)
			}
		}
	}
	if got, err := InspectRotationCapacity(dir, testLimits()); !errors.Is(err, ErrFull) || got != (RotationCapacity{}) {
		t.Fatal("overlong inventory returned a subtotal", got, err)
	}
}

func TestRotationCapacityStorageBoundaries(t *testing.T) {
	const block = 4096
	const required = (rotationRecovery / block) + 2 + 2 + 1
	fs := unix.Statfs_t{Frsize: block, Blocks: required, Bfree: required, Bavail: required, Files: 3, Ffree: 3}
	r := RotationCapacity{Segments: rotationSegments - 1, SegmentBytes: rotationData - 2*block, MetadataBytes: rotationMetadata - 3*block}
	check := func(report RotationCapacity, stat unix.Statfs_t, want bool) {
		t.Helper()
		got, err := rotationPressure(report, block+1, stat)
		if err != nil || got != want {
			t.Fatal("wrong capacity verdict", got, want, err)
		}
	}
	check(r, fs, false)
	data, meta := r, r
	data.SegmentBytes++
	meta.MetadataBytes++
	check(data, fs, true)
	check(meta, fs, true)
	blocks, inodes, readOnly := fs, fs, fs
	blocks.Bavail--
	inodes.Ffree--
	readOnly.Flags |= unix.ST_RDONLY
	check(r, blocks, true)
	check(r, inodes, true)
	check(r, readOnly, true)
	dynamic := fs
	dynamic.Files, dynamic.Ffree = 0, 0
	check(r, dynamic, true)
	dynamic.Type = unix.BTRFS_SUPER_MAGIC
	check(r, dynamic, false)
	dynamic.Bavail--
	check(r, dynamic, true)
	fs.Frsize = 0
	if _, err := rotationPressure(r, block, fs); !errors.Is(err, ErrUnsafeStorage) {
		t.Fatal("invalid allocation unit", err)
	}
	for _, bad := range []int64{-1, math.MaxInt64} {
		if _, err := rotationBytes(unix.Stat_t{Blocks: bad}); !errors.Is(err, ErrUnsafeStorage) {
			t.Fatal("unrepresentable allocation", err)
		}
	}
}

func TestRotationCapacityRequiresCompleteEnumeration(t *testing.T) {
	for _, tc := range []struct {
		name           string
		result         []string
		terminal, want error
	}{
		{"complete", nil, io.EOF, nil},
		{"no-progress", nil, nil, io.ErrNoProgress},
		{"concurrent-error", nil, errors.Join(io.EOF, unix.EIO), unix.EIO},
		{"read-failed", []string{otherName}, unix.EIO, unix.EIO},
		{"one-too-many", []string{otherName}, nil, ErrFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			names, err := rotationNames(func(n int) ([]string, error) {
				if n != rotationEntries+1-calls || n < 1 {
					t.Fatalf("read request exceeded remaining budget: %d", n)
				}
				calls++
				if calls <= rotationEntries {
					return []string{testName}, nil
				}
				return tc.result, tc.terminal
			})
			if calls != rotationEntries+1 || !errors.Is(err, tc.want) || (err != nil && names != nil) || (err == nil && len(names) != rotationEntries) {
				t.Fatal("incorrect enumeration outcome", calls, len(names), err)
			}
		})
	}
}

func TestJournalAppendKeepsRecoveryReserve(t *testing.T) {
	const block = 4096
	const required = (rotationRecovery / block) + 2 + (maxCheckpointBundleBytes+block-1)/block + 1
	fs := unix.Statfs_t{Frsize: block, Blocks: required, Bfree: required, Bavail: required, Files: 3, Ffree: 3}
	check := func(next unix.Statfs_t, want error) {
		t.Helper()
		if err := checkAppendReserve(block+1, next); !errors.Is(err, want) {
			t.Fatalf("reserve verdict: got %v, want %v", err, want)
		}
	}
	check(fs, nil)
	low := fs
	low.Bavail--
	check(low, ErrStoragePressure)
	low = fs
	low.Ffree--
	check(low, ErrStoragePressure)
	low = fs
	low.Flags |= unix.ST_RDONLY
	check(low, ErrStoragePressure)
	low = fs
	low.Frsize = 0
	check(low, ErrUnsafeStorage)
	low = fs
	low.Files, low.Ffree = 0, 0
	check(low, ErrStoragePressure)
	low.Type = unix.BTRFS_SUPER_MAGIC
	check(low, nil)
}

func TestJournalCreationReservesSegmentAndMetadataSeparately(t *testing.T) {
	const block = 4096
	const required = (rotationRecovery / block) + (maxCheckpointBundleBytes+block-1)/block + 1
	fs := unix.Statfs_t{Frsize: block, Blocks: required + 2, Bfree: required + 2, Bavail: required + 2, Files: 3, Ffree: 3}
	if err := checkWriteReserve(block+1, fs); err != nil {
		t.Fatal(err)
	}
	fs.Bavail--
	if err := checkWriteReserve(block+1, fs); !errors.Is(err, ErrStoragePressure) {
		t.Fatal("partial segment allowance accepted", err)
	}
	fs.Bavail = required
	if err := checkWriteReserve(0, fs); err != nil {
		t.Fatal("checkpoint charged for segment a second time", err)
	}
	for i := range 3 {
		low := fs
		switch i {
		case 0:
			low.Bavail--
		case 1:
			low.Ffree--
		case 2:
			low.Flags |= unix.ST_RDONLY
		}
		if err := checkWriteReserve(0, low); !errors.Is(err, ErrStoragePressure) {
			t.Fatal("checkpoint ignored storage pressure", err)
		}
	}
	dir, _ := testDirectory(t)
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	if err := checkCreationReserve(dir, 0); !errors.Is(err, ErrUnsafeStorage) {
		t.Fatal("unreadable directory capacity accepted", err)
	}
}
