//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

var errDebHistoryRetentionPending = errors.New("resume recover-removal deb historical-config with the same verified backups and approval before reviewing operator configuration")

// Both public generic operations use the historical writer's existing dpkg
// lease. Hold it from the custody inspection through receipt publication or
// replay, including when there was no archive selection at entry.
func withDebHistoryRetention(action func() error) (result error) {
	applies, err := debPreparationProfile()
	if err != nil {
		return err
	}
	if !applies {
		return action()
	}
	ctx, cancel, err := nativeUpdateContext(context.Background())
	if err != nil {
		return err
	}
	defer cancel()
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, backend.close()) }()
	return backend.withRetentionLease(ctx, func() error {
		return afterDebHistoryRetentionScan(visitDebHistoryRetentionSelections, func(index debRepairOriginIndex) error {
			return verifyDebHistoryRetention(ctx, index)
		})
	}, action)
}

func (b *debFinishBackend) withRetentionLease(ctx context.Context, guard, action func() error) error {
	return b.withLease(ctx, b.origin, func() error {
		if err := guard(); err != nil {
			return err
		}
		return action()
	})
}

// The discovery walk owns the repair catalog flock. Revalidation acquires
// the update and repair catalog flocks in their original order, only after
// discovery releases its descriptor. The outer dpkg lease spans both phases.
func afterDebHistoryRetentionScan(scan func(func(debRepairOriginIndex) error) error, verify func(debRepairOriginIndex) error) error {
	var selected *debRepairOriginIndex
	err := scan(func(index debRepairOriginIndex) error {
		if selected != nil {
			return errors.New("multiple historical repair selections require separate recovery")
		}
		selected = &index
		return nil
	})
	if err != nil || selected == nil {
		return err
	}
	return verify(*selected)
}

func visitDebHistoryRetentionSelections(selectIndex func(debRepairOriginIndex) error) error {
	return visitDebRepairExecutions(func(custody *pinnedServiceDirectory) error {
		index, err := debHistoryRetentionIndex(custody)
		if err != nil || index == nil {
			return err
		}
		return selectIndex(*index)
	})
}

func debHistoryRetentionIndex(custody *pinnedServiceDirectory) (*debRepairOriginIndex, error) {
	attempt, err := readDebPreparedXattr[debHistoryAttempt](custody.file, debHistoryAttemptAttribute)
	if err != nil {
		return nil, err
	}
	selection, err := readDebPreparedXattr[debHistorySelection](custody.file, debHistoryAttribute)
	if err != nil || attempt == nil && selection == nil {
		return nil, err
	}
	original, err := readDebPreparedBarrier(custody)
	if err != nil || original == nil {
		return nil, errors.Join(errDebHistoryRetentionPending, err)
	}

	// A later installation can retain an earlier installation's archive.
	// An original public barrier or a still-selected execution must pass
	// full authentication; losing the repair index cannot permit a replay.
	live, err := debFinishNamedFile(RemovalTombstonePath, 0600, int64(len(RemovalTombstoneRecord)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	active := err == nil && live == original.Barrier
	if _, err := os.Lstat("/var/lib/dpkg/info/syswarden.prerm"); errors.Is(err, os.ErrNotExist) && !active {
		return nil, nil
	} else if err != nil {
		return nil, errors.Join(errDebHistoryRetentionPending, err)
	}
	index, err := readDEBRepairIndex("syswarden")
	if err != nil {
		return nil, err
	}
	if index == nil || filepath.Base(custody.root.Name()) != "execution-"+index.Execution {
		if active {
			return nil, errDebHistoryRetentionPending
		}
		return nil, nil
	}
	if !active || selection == nil {
		return nil, errDebHistoryRetentionPending
	}
	return index, nil
}

func verifyDebHistoryRetention(ctx context.Context, selected debRepairOriginIndex) (result error) {
	index, err := readDEBRepairIndex("syswarden")
	if err != nil || index == nil || *index != selected {
		return errors.Join(errDebHistoryRetentionPending, err)
	}
	origin, err := readDEBRepairedInstallation(ctx, *index)
	if err != nil {
		return err
	}
	custody, source, err := openDebPreparedOrigin(origin)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(custody)) }()
	marker, err := debPreparedMarker(custody, filepath.Dir(RemovalTombstonePath), source, false)
	if err != nil || marker == nil {
		return errors.Join(errDebHistoryRetentionPending, err)
	}
	archive, p, _, err := debHistoryReadPlan(custody, origin, marker)
	if err != nil || archive == nil {
		return errors.Join(errDebHistoryRetentionPending, err)
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(archive)) }()
	return p.completedRetention(archive, operatorRetentionRecordsPath)
}

// The generic interface can accept later administrator edits once all four
// originals and the original two-file decision are durable. Its normal replay
// rules continue to govern those edits independently of native teardown.
func (p debHistoryPlan) completedRetention(archive *pinnedServiceDirectory, records string) error {
	for _, i := range debHistoricalArchive {
		found, err := debHistoryAtLocation(archive, debHistoricalNames[i], p.Files[i])
		if err != nil || !found {
			return errors.Join(errDebHistoryRetentionPending, err)
		}
	}
	var complete bool
	_, err := readOperatorConfigurationDecisionsWith(records, func(_ string, d OperatorConfigurationRetentionPlan) {
		if d.RetainedFreshTemplate != nil || len(d.Files) != 2 {
			return
		}
		for n, i := range []int{2, 3} {
			file, want := d.Files[n], p.Files[i]
			g := want.Generation
			if file.Path != debHistoricalPath(i) || file.SHA256 != want.SHA256 || file.Size != want.Bytes ||
				file.Identity != (LegacyLogRetentionIdentity{g.Device, g.Inode, g.Mode, g.UID, g.GID}) {
				return
			}
		}
		complete = true
	})
	if err != nil || !complete {
		return errors.Join(errDebHistoryRetentionPending, err)
	}
	return nil
}
