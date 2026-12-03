//go:build linux

package system

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io/fs"
	"path"
	"path/filepath"
)

// ObservedNames is non-nil only on shared ancestors: other child names are
// outside that narrow watch. ChildMetadata never permits namespace replacement.
type nativeUpdateWatchAllowance struct {
	Names         map[string]bool
	ObservedNames map[string]bool
	ChildMetadata map[string]bool
	Metadata      bool
	Retire        bool
}

func (allow nativeUpdateWatchAllowance) accepts(name string, mask uint32) bool {
	if mask&(unix.IN_Q_OVERFLOW|unix.IN_UNMOUNT|unix.IN_MOVE_SELF) != 0 {
		return false
	}
	if name != "" {
		if allow.ObservedNames != nil && !allow.ObservedNames[name] {
			return mask & ^uint32(unix.IN_ATTRIB|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ISDIR) == 0
		}
		if allow.ChildMetadata[name] && mask == unix.IN_ATTRIB|unix.IN_ISDIR {
			return true
		}
		return allow.Names[name] && mask & ^uint32(unix.IN_ATTRIB|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ISDIR) == 0
	}
	if allow.Metadata && mask == unix.IN_ATTRIB|unix.IN_ISDIR || allow.Metadata && mask == unix.IN_ATTRIB {
		return true
	}
	return allow.Retire && mask != 0 && mask & ^uint32(unix.IN_DELETE_SELF|unix.IN_IGNORED|unix.IN_ISDIR) == 0
}
func (m *nativeUpdateMonitor) watchBuildIDs(ctx context.Context, plan *nativeUpdatePreparation, upgrading bool) error {
	if plan.Format != packageFormatRPM || len(nativeUpdateBuildIDDirectories(plan)) == 0 {
		return nil
	}
	if plan.RPMBuildIDs == nil {
		return errors.New("RPM shared-tree watch lacks original custody")
	}
	allowed := map[string]nativeUpdateWatchAllowance{}
	for _, record := range plan.RPMBuildIDs.Directories {
		allowed[record.Path] = nativeUpdateWatchAllowance{Names: map[string]bool{}, Metadata: true, Retire: record.MayRetire}
	}
	for _, record := range plan.RPMBuildIDs.Directories {
		if record.Absent || record.MayRetire {
			parent, exists := allowed[path.Dir(record.Path)]
			if !exists || parent.Names == nil {
				return errors.New("RPM shared-tree directory mutation lacks a reviewed parent")
			}
			parent.Names[path.Base(record.Path)] = true
			allowed[path.Dir(record.Path)] = parent
		}
	}
	for _, archive := range []nativeUpdateArchive{plan.Source.Archive, plan.Candidate.Archive} {
		for name := range nativeUpdateBuildIDLinks(archive) {
			parent, exists := allowed[path.Dir(name)]
			if !exists {
				return errors.New("RPM shared-tree watch omitted a signed link parent")
			}
			parent.Names[path.Base(name)] = true
			allowed[path.Dir(name)] = parent
		}
	}
	if m.nativeEvents == nil {
		m.nativeEvents = map[int]nativeUpdateWatchAllowance{}
	}
	err := filepath.WalkDir("/"+nativeUpdateBuildIDRoot, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		if len(m.filters)+len(m.nativeEvents) >= 4096 {
			return errors.New("RPM shared-tree watch exceeds bound")
		}
		mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DONT_FOLLOW | unix.IN_ONLYDIR)
		wd, err := unix.InotifyAddWatch(m.fd, name, mask)
		if err != nil {
			return err
		}
		if _, overlap := m.filters[wd]; overlap {
			return errors.New("RPM payload authority overlaps administrator protection")
		}
		// Recovery never replays the manager, so even reviewed product links
		// receive no mutation allowance while terminal evidence is inspected.
		if upgrading {
			m.nativeEvents[wd] = allowed[name[1:]]
		} else {
			m.nativeEvents[wd] = nativeUpdateWatchAllowance{}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return m.Revalidate(ctx)
}
