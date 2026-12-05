//go:build linux

package system

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
)

// A native transaction may replace its database files and update their
// existing parents' directory bookkeeping. It cannot replace that ancestry,
// alter its authority, or use database equality to excuse configuration drift.
func attestAPKExecutionHost(original, current []apkTransitionHostEntry, plan apkTransitionPlan) error {
	before, err := apkExecutionHostInventory(original)
	if err != nil {
		return fmt.Errorf("APK original host evidence is invalid: %w", err)
	}
	after, err := apkExecutionHostInventory(current)
	if err != nil {
		return fmt.Errorf("APK result host evidence is invalid: %w", err)
	}
	if len(before) != len(after) {
		return errors.New("APK changed the retained host inventory")
	}
	for path, entry := range before {
		observed, exists := after[path]
		if !exists {
			return errors.New("APK lost a retained host entry")
		}
		switch path {
		case "etc", "etc/apk", "lib", "lib/apk", "lib/apk/db":
			expected, actual := entry.Identity, observed.Identity
			// Atomic native publication can change these directory fields.
			// Device, inode, type, permissions and owner must remain exact.
			expected.Links, expected.Size = actual.Links, actual.Size
			expected.ModifiedSec, expected.ModifiedNS = actual.ModifiedSec, actual.ModifiedNS
			expected.ChangedSec, expected.ChangedNS = actual.ChangedSec, actual.ChangedNS
			if expected != actual {
				return fmt.Errorf("APK replaced or changed native ancestry authority: %s", path)
			}
		case apkTransitionTriggersPath:
			// Checked below with native semantic rows and exact filesystem authority.
		case "etc/apk/world", "lib/apk/db/installed":
			a, b := entry.Identity, observed.Identity
			if a.Device != b.Device || a.Mode != b.Mode || a.UID != b.UID || a.GID != b.GID {
				return fmt.Errorf("APK changed native database ownership or access: %s", path)
			}
		default:
			if !reflect.DeepEqual(entry, observed) {
				return fmt.Errorf("APK retained original identity or bytes changed: %s", path)
			}
		}
	}
	if err := attestAPKTransitionTriggerPreservation(before, after, plan); err != nil {
		return err
	}
	return attestAPKExecutionNativeState(before["etc/apk/world"].Content, before["lib/apk/db/installed"].Content, after["etc/apk/world"].Content, after["lib/apk/db/installed"].Content, plan)
}

// Snapshots cross a durable JSON boundary. Verify a complete, canonical and
// unambiguous inventory before indexing it; duplicate paths must never shadow
// retained evidence, and an omitted ancestor must never disappear from review.
func apkExecutionHostInventory(entries []apkTransitionHostEntry) (map[string]apkTransitionHostEntry, error) {
	directories := map[string]bool{".": true, "usr": true, "usr/local": true, "usr/local/bin": true, "etc": true, "etc/apk": true, "lib": true, "lib/apk": true, "lib/apk/db": true, "etc/syswarden": true}
	files := map[string]bool{"etc/apk/world": true, "lib/apk/db/installed": true, apkTransitionTriggersPath: true}
	aliases := map[string]bool{"usr/local/bin/syswarden": true, "usr/local/bin/syswarden-tui": true}
	if len(entries) < len(directories)+len(files)+len(aliases) || len(entries) > 2048 {
		return nil, errors.New("incomplete or excessive APK host inventory")
	}
	result := make(map[string]apkTransitionHostEntry, len(entries))
	previous, total := "", 0
	for _, entry := range entries {
		path := entry.Path
		if path == "" || filepath.IsAbs(path) || filepath.Clean(path) != path || path <= previous || strings.ContainsAny(path, "\x00\r\n") {
			return nil, errors.New("APK host inventory is not canonical and strictly ordered")
		}
		if !directories[path] && !files[path] && !aliases[path] && !strings.HasPrefix(path, "etc/syswarden/") {
			return nil, errors.New("APK host inventory contains an unexpected path")
		}
		previous = path
		kind := entry.Identity.Mode & syscall.S_IFMT
		if entry.Absent {
			if !aliases[path] && path != apkTransitionTriggersPath || entry.Identity != (apkTransitionIdentity{}) || entry.LinkTarget != "" || len(entry.Content) != 0 {
				return nil, errors.New("APK required host evidence is absent or contradictory")
			}
		} else {
			if entry.Identity.Inode == 0 || entry.Identity.Links == 0 || entry.Identity.Size < 0 {
				return nil, errors.New("APK host evidence lacks a filesystem identity")
			}
			if directories[path] && kind != syscall.S_IFDIR || files[path] && kind != syscall.S_IFREG {
				return nil, errors.New("APK native ancestry or database changed type")
			}
			switch kind {
			case syscall.S_IFDIR:
				if aliases[path] || len(entry.Content) != 0 || entry.LinkTarget != "" {
					return nil, errors.New("APK directory evidence is contradictory")
				}
			case syscall.S_IFREG:
				if entry.Identity.Links != 1 || int64(len(entry.Content)) != entry.Identity.Size || entry.LinkTarget != "" {
					return nil, errors.New("APK original file is linked or has inconsistent content evidence")
				}
			case syscall.S_IFLNK:
				if !aliases[path] || entry.Identity.Links != 1 || entry.LinkTarget == "" || len(entry.LinkTarget) > 4096 || len(entry.Content) != 0 {
					return nil, errors.New("APK host link is unsupported or ambiguous")
				}
			default:
				return nil, errors.New("APK host evidence contains an unsupported filesystem object")
			}
		}
		total += len(entry.Content)
		if total > maximumAPKTransitionSnapshotBytes {
			return nil, errors.New("APK host content exceeds its evidence bound")
		}
		result[path] = entry
	}
	for _, required := range []map[string]bool{directories, files, aliases} {
		for path := range required {
			if _, ok := result[path]; !ok {
				return nil, errors.New("APK host inventory omits required evidence")
			}
		}
	}
	for path := range result {
		if path == "." {
			continue
		}
		parent, ok := result[filepath.Dir(path)]
		if !ok || parent.Absent || parent.Identity.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return nil, errors.New("APK host inventory lacks its recorded directory ancestry")
		}
	}
	return result, nil
}
