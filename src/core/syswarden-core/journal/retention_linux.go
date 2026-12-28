package journal

import (
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

// The proposed 512 MiB profile partitions storage so segment growth cannot
// borrow the checkpoint or recovery allowance.
const (
	rotationSegments = 60
	rotationMetadata = 24 << 20
	rotationRecovery = 8 << 20
	rotationData     = (512 << 20) - rotationMetadata - rotationRecovery
	rotationEntries  = 3 * rotationSegments // segment, final checkpoint and pending copy
)

// RotationCapacity reports physical allocation in one private segment directory.
// MetadataBytes includes the directory and both kinds of checkpoint files.
// Pressure and RecoveryRequired are independent reasons to stop. Neither a
// clean layout nor available space authenticates a publication or permits
// writing, archiving or retiring evidence.
type RotationCapacity struct {
	Segments, Checkpoints, Pending int
	SegmentBytes, MetadataBytes    int64
	Pressure, RecoveryRequired     bool
}

// InspectRotationCapacity takes the same exclusive, nonblocking directory lock
// as a writer. It inspects only storage and checkpoint shape, never payloads,
// signatures or retention eligibility. Callers must verify history separately.
// The lock ends at return. No space is reserved and no file is changed.
func InspectRotationCapacity(directory *os.File, next Limits) (RotationCapacity, error) {
	if next.MaxBytes < 1 || next.MaxBytes > contracts.MaxJournalScanBytes ||
		next.MaxFrames < 1 || next.MaxFrames > contracts.MaxJournalScanFrames {
		return RotationCapacity{}, ErrInvalidOptions
	}
	dir, err := openDirectory(directory)
	if err != nil {
		return RotationCapacity{}, err
	}
	report, err := inspectRotation(dir, int64(next.MaxBytes))
	if err = errors.Join(err, dir.Close()); err != nil {
		return RotationCapacity{}, err
	}
	return report, nil
}

func inspectRotation(dir *os.File, next int64) (RotationCapacity, error) {
	fd := int(dir.Fd())
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || !privateDirectory(before) {
		return RotationCapacity{}, errors.Join(ErrUnsafeStorage, err)
	}
	names, err := rotationNames(dir.Readdirnames)
	if err != nil {
		return RotationCapacity{}, err
	}
	files := make(map[string]unix.Stat_t, len(names))
	seen := make(map[uint64]bool, len(names))
	for _, name := range names {
		var st unix.Stat_t
		if err = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			!privateFile(st) || st.Dev != before.Dev || seen[st.Ino] {
			return RotationCapacity{}, errors.Join(ErrUnsafeStorage, err)
		}
		seen[st.Ino] = true
		files[name] = st
	}
	report, err := rotationUsage(dir, before, files)
	if err != nil {
		return RotationCapacity{}, err
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(fd, &fs); err != nil {
		return RotationCapacity{}, err
	}
	if err = unchangedRotation(fd, before, files); err != nil {
		return RotationCapacity{}, err
	}
	report.Pressure, err = rotationPressure(report, next, fs)
	if err != nil {
		return RotationCapacity{}, err
	}
	return report, nil
}

func unchangedRotation(fd int, before unix.Stat_t, files map[string]unix.Stat_t) error {
	for name, original := range files {
		var current unix.Stat_t
		if err := unix.Fstatat(fd, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			!sameStamp(original, current) || original.Blocks != current.Blocks {
			return errors.Join(ErrChanged, err)
		}
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !sameStamp(before, after) || before.Blocks != after.Blocks {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

// A short positive read is not proof of completeness. At the limit one
// final read must observe EOF without another entry or a concurrent error.
func rotationNames(read func(int) ([]string, error)) ([]string, error) {
	var names []string
	for {
		batch, err := read(rotationEntries + 1 - len(names))
		if err == io.EOF && len(batch) == 0 {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return nil, io.ErrNoProgress
		}
		if len(batch) > rotationEntries-len(names) {
			return nil, ErrFull
		}
		names = append(names, batch...)
	}
}

// Linux st_blocks counts 512-byte units, including preallocated extents.
// Bound every addend so the directory and all file allocations fit in int64.
func rotationBytes(st unix.Stat_t) (int64, error) {
	if st.Blocks < 0 || st.Blocks > math.MaxInt64/512/(rotationEntries+1) {
		return 0, ErrUnsafeStorage
	}
	return st.Blocks * 512, nil
}

func rotationUsage(dir *os.File, directory unix.Stat_t, files map[string]unix.Stat_t) (RotationCapacity, error) {
	allocated, err := rotationBytes(directory)
	if err != nil {
		return RotationCapacity{}, err
	}
	report := RotationCapacity{MetadataBytes: allocated}
	for name, st := range files {
		n, err := rotationBytes(st)
		if err != nil {
			return RotationCapacity{}, err
		}
		if validName(name) {
			if st.Size > contracts.MaxJournalScanBytes {
				return RotationCapacity{}, ErrUnsafeStorage
			}
			report.Segments++
			report.SegmentBytes += n
			_, final := checkpointNames(name)
			if _, found := files[final]; !found {
				report.RecoveryRequired = true
			}
			continue
		}
		final := strings.TrimSuffix(name, ".pending")
		base, ok := strings.CutSuffix(final, ".checkpoint")
		if !ok || !validName(base) || st.Size > maxCheckpointBundleBytes {
			return RotationCapacity{}, ErrUnsafeStorage
		}
		report.MetadataBytes += n
		if name != final {
			report.Pending++
			report.RecoveryRequired = true
			continue
		}
		report.Checkpoints++
		segment, ok := files[base]
		if !ok {
			report.RecoveryRequired = true
			continue
		}
		bundle, stamp, err := readCheckpointSnapshot(dir, name)
		if err != nil || !sameStamp(stamp, st) || stamp.Blocks != st.Blocks {
			return RotationCapacity{}, errors.Join(ErrChanged, err)
		}
		checkpoint, _, err := decodeCheckpointBundle(bundle)
		if err != nil {
			report.RecoveryRequired = true
			continue
		}
		cp, err := contracts.DecodeJournalCheckpoint(checkpoint)
		if err != nil || cp.SegmentBytes != strconv.FormatInt(segment.Size, 10) {
			report.RecoveryRequired = true
		}
	}
	return report, nil
}

// Apply the same conservative per-file rounding and free inode floor as
// rotation. This is a per-append check, not a rescan of retained history.
func checkAppendReserve(size int, fs unix.Statfs_t) error {
	if size <= 0 || size > contracts.MaxJournalScanBytes {
		return ErrInvalidOptions
	}
	return checkWriteReserve(size, fs)
}

// Recheck the locked directory immediately before creating a new name.
// A checkpoint consumes the metadata allowance only. New segments also
// need space for their configured byte ceiling.
func checkCreationReserve(dir *os.File, segmentBytes int) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return errors.Join(ErrUnsafeStorage, err)
	}
	return checkWriteReserve(segmentBytes, fs)
}

func checkWriteReserve(size int, fs unix.Statfs_t) error {
	pressure, err := rotationPressure(RotationCapacity{}, int64(size), fs)
	if err != nil {
		return err
	}
	if pressure {
		return ErrStoragePressure
	}
	return nil
}

func rotationPressure(r RotationCapacity, next int64, fs unix.Statfs_t) (bool, error) {
	// Available blocks exclude privileged reserves. Round both new files up
	// independently and budget a directory block for their entries.
	if fs.Frsize <= 0 || fs.Frsize > rotationRecovery || fs.Bavail > fs.Bfree ||
		fs.Bfree > fs.Blocks || fs.Ffree > fs.Files {
		return false, ErrUnsafeStorage
	}
	unit := fs.Frsize
	blocks := func(n int64) int64 { return (n + unit - 1) / unit }
	data := blocks(next)
	meta := blocks(maxCheckpointBundleBytes) + 1
	needed := data + meta + blocks(rotationRecovery)
	if needed < 0 {
		return false, ErrUnsafeStorage
	}
	// Btrfs allocates inodes dynamically and reports both counts as zero.
	// An exhausted fixed pool, or absent counts on other filesystems, still
	// stops rotation. Allocation can always fail after this estimate.
	dynamic := fs.Type == unix.BTRFS_SUPER_MAGIC && fs.Files == 0 && fs.Ffree == 0
	return r.Segments >= rotationSegments || r.SegmentBytes > rotationData-data*unit ||
		r.MetadataBytes > rotationMetadata-meta*unit || fs.Bavail < uint64(needed) ||
		(!dynamic && fs.Ffree < 3) || fs.Flags&unix.ST_RDONLY != 0, nil
}
