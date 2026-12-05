//go:build linux

package system

import (
	"errors"
	"path"
	"sort"
	"strings"
	"syscall"
)

const apkTransitionTriggersPath = "lib/apk/db/triggers"

// apk-tools 2.14 uses checksum-qualified rows and fnmatch(FNM_PATHNAME) on
// modified directory names. Restrict accepted patterns to literals, '*' and '?',
// for which path.Match has the same slash boundary. No trigger effects are
// admitted: an overlap with either retired source or candidate ancestry refuses.
func apkTransitionTriggerRows(raw, database []byte, selected string, directories map[string]bool) ([]string, error) {
	if len(raw) > 1<<20 || len(raw) > 0 && raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\x00\r\t") {
		return nil, errors.New("APK trigger registry is malformed or exceeds its bound")
	}
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return nil, err
	}
	var rows []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			if len(raw) == 0 {
				continue
			}
			return nil, errors.New("APK trigger registry has an empty record")
		}
		fields := strings.Split(line, " ")
		if len(fields) < 2 || len(fields) > 129 || !validAPKRetentionChecksum(fields[0]) {
			return nil, errors.New("APK trigger identity or pattern count is unsupported")
		}
		owner := ""
		for name, record := range records {
			if sameAPKScriptChecksum(fields[0], record.checksum) {
				if owner != "" {
					return nil, errors.New("APK trigger checksum has competing native owners")
				}
				owner = name
			}
		}
		if owner == "" || owner == selected || seen[owner] {
			return nil, errors.New("APK trigger registry has unknown, selected-product or duplicated authority")
		}
		seen[owner] = true
		patterns := map[string]bool{}
		for _, pattern := range fields[1:] {
			if len(pattern) > 4096 || pattern == "" || !strings.HasPrefix(pattern, "/") || path.Clean(pattern) != pattern || strings.Trim(pattern, "/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.+-*?") != "" || patterns[pattern] {
				return nil, errors.New("APK trigger pattern is ambiguous or outside the bounded native matching contract")
			}
			for _, component := range strings.Split(pattern, "/") {
				if component == ".." || component == "." {
					return nil, errors.New("APK trigger pattern is not canonical")
				}
			}
			patterns[pattern] = true
			for directory := range directories {
				matched, err := path.Match(pattern, directory)
				if err != nil || matched {
					return nil, errors.Join(errors.New("APK transaction paths activate an unreviewed installed trigger"), err)
				}
			}
		}
		ordered := append([]string(nil), fields[1:]...)
		sort.Strings(ordered)
		// Bind the native identity and every pattern while allowing native row order.
		rows = append(rows, owner+"\t"+records[owner].checksum+"\t"+strings.Join(ordered, " "))
	}
	sort.Strings(rows)
	return rows, nil
}

func apkTransitionTriggerDirectories(database []byte, selected string, inventory []apkTransitionMember) (map[string]bool, error) {
	return apkTransitionTriggerDirectoriesForSource(database, selected, inventory, nil)
}

func apkTransitionTriggerDirectoriesForSource(database []byte, selected string, inventory []apkTransitionMember, source *apkHistoricalSourceRecord) (map[string]bool, error) {
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return nil, err
	}
	original, ok := records[selected]
	if !ok || !validNativeProductPackageName(selected) {
		return nil, errors.New("APK trigger scope lacks exact original package registration")
	}
	// The legacy transition only transfers package-owned hooks. Never dispatch
	// a native replacement that needs an independent published-hook receipt.
	if _, managed := original.entries[apkRecoveryHookSourcePath]; managed {
		return nil, errors.New("APK update has no transfer for the installed managed recovery hook")
	}
	directories := map[string]bool{}
	add := func(name string, directory bool) error {
		if name == "" || path.Clean(name) != name || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") {
			return errors.New("APK trigger scope contains an unsafe payload path")
		}
		if !directory {
			name = path.Dir(name)
		}
		for name != "." && name != "/" {
			directories["/"+name] = true
			name = path.Dir(name)
		}
		directories["/"] = true
		return nil
	}
	for name, entry := range original.entries {
		if err := add(name, entry.mode&syscall.S_IFMT == syscall.S_IFDIR); err != nil {
			return nil, err
		}
	}
	for _, entry := range inventory {
		if entry.Stream == "apk-data" {
			if entry.Path == apkRecoveryHookSourcePath {
				if source == nil {
					return nil, errors.New("APK update has no transfer for the candidate managed recovery hook")
				}
				if source.Contract != apkHistoricalSourceContract || selected != "syswarden" || original.version != "4.10.4" ||
					original.architecture != "x86_64" || source.APKChecksum != original.checksum ||
					source.RegistrationSHA256 != apkTransitionDigest([]byte(original.raw)) || apkHasSharedDirectoryClaim(records) {
					return nil, errors.New("APK managed hook preparation requires the authenticated historical registration and an unclaimed shared hook directory")
				}
				for _, record := range records {
					if _, claimed := record.entries[apkRecoveryHookSourcePath]; claimed {
						return nil, errors.New("APK incoming private hook source already has a package owner")
					}
				}
				if err := add(apkRecoveryHookInstalledPath, false); err != nil {
					return nil, err
				}
			}
			if err := add(entry.Path, entry.Directory); err != nil {
				return nil, err
			}
		}
	}
	return directories, nil
}

func admitAPKTransitionTriggers(snapshot []apkTransitionHostEntry, selected string, inventory []apkTransitionMember) error {
	return admitAPKTransitionTriggersForSource(snapshot, selected, inventory, nil)
}

func admitAPKTransitionTriggersForSource(snapshot []apkTransitionHostEntry, selected string, inventory []apkTransitionMember, source *apkHistoricalSourceRecord) error {
	var database, registry []byte
	databaseSeen, registrySeen := false, false
	for _, entry := range snapshot {
		switch entry.Path {
		case "lib/apk/db/installed":
			if databaseSeen || entry.Absent {
				return errors.New("APK trigger source database is ambiguous")
			}
			databaseSeen = true
			database = entry.Content
		case apkTransitionTriggersPath:
			if registrySeen {
				return errors.New("APK trigger source registry is duplicated")
			}
			registrySeen = true
			registry = entry.Content
		}
	}
	if !databaseSeen || !registrySeen {
		return errors.New("APK trigger source evidence is incomplete")
	}
	directories, err := apkTransitionTriggerDirectoriesForSource(database, selected, inventory, source)
	if err != nil {
		return err
	}
	_, err = apkTransitionTriggerRows(registry, database, selected, directories)
	return err
}

func attestAPKTransitionTriggerPreservation(before, after map[string]apkTransitionHostEntry, plan apkTransitionPlan) error {
	original, present := before[apkTransitionTriggersPath]
	current, currentPresent := after[apkTransitionTriggersPath]
	if !present || !currentPresent {
		return errors.New("APK native result omits trigger evidence")
	}
	if current.Absent && !original.Absent {
		return errors.New("APK removed the original trigger registry")
	}
	if !current.Absent {
		expected := original.Identity
		if original.Absent {
			expected = after["lib/apk/db"].Identity
			expected.Mode = syscall.S_IFREG | 0644
		}
		actual := current.Identity
		if actual.Device != expected.Device || actual.Mode != expected.Mode || actual.UID != expected.UID || actual.GID != expected.GID || actual.Links != 1 {
			return errors.New("APK changed trigger registry authority")
		}
	}
	var source *apkHistoricalSourceRecord
	if plan.ManagedHookParent != nil {
		source = plan.HistoricalSource
	}
	directories, err := apkTransitionTriggerDirectoriesForSource(before["lib/apk/db/installed"].Content, plan.PackageName, plan.Inventory, source)
	if err != nil {
		return err
	}
	a, err := apkTransitionTriggerRows(original.Content, before["lib/apk/db/installed"].Content, plan.PackageName, directories)
	if err != nil {
		return err
	}
	b, err := apkTransitionTriggerRows(current.Content, after["lib/apk/db/installed"].Content, plan.PackageName, directories)
	if err != nil {
		return err
	}
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		return errors.New("APK changed unrelated installed trigger registrations")
	}
	return nil
}
