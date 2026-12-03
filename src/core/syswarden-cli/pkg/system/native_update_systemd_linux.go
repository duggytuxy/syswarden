//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type nativeUpdateUnitPart struct {
	Path               string                `json:"path"`
	SHA256             string                `json:"sha256"`
	Identity           apkTransitionIdentity `json:"identity"`
	PackageReplacement bool                  `json:"package_replacement,omitempty"`
}
type nativeUpdateUnitDirectory struct {
	Path     string                `json:"path"`
	Identity apkTransitionIdentity `json:"identity"`
	Members  []string              `json:"members"`
}
type nativeUpdateUnitDefinition struct {
	Unit         string                      `json:"unit"`
	LoadedSHA256 string                      `json:"loaded_sha256"`
	Parts        []nativeUpdateUnitPart      `json:"parts"`
	Directories  []nativeUpdateUnitDirectory `json:"directories"`
}

const nativeUpdateUnitProperties = "LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,NeedDaemonReload,MainPID,Type,RemainAfterExit,ExecStart,ExecStartPre,ExecStartPost,ExecReload,ExecStop,ExecStopPost,User,Group,SupplementaryGroups,WorkingDirectory,RootDirectory,Environment,EnvironmentFiles,Requires,Wants,BindsTo,PartOf,Before,After,Restart,RestartUSec,TimeoutStartUSec,TimeoutStopUSec,KillMode,KillSignal,ProtectSystem,ProtectHome,ReadWritePaths,ReadOnlyPaths,InaccessiblePaths,NoNewPrivileges,PrivateTmp,PrivateDevices,ProtectKernelTunables,ProtectKernelModules,ProtectControlGroups,CapabilityBoundingSet,AmbientCapabilities,RestrictAddressFamilies"

func nativeUpdateUnitPropertyLines(raw []byte) (map[string]string, string, bool, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\x00\r") {
		return nil, "", false, errors.New("native loaded unit properties are malformed")
	}
	allowed := map[string]bool{}
	for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
		allowed[key] = true
	}
	values := map[string]string{}
	var stable []string
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !allowed[key] {
			return nil, "", false, errors.New("native loaded unit property is unreviewed")
		}
		if _, exists := values[key]; exists {
			return nil, "", false, errors.New("native loaded unit property is duplicated")
		}
		values[key] = value
		if key != "NeedDaemonReload" {
			stable = append(stable, line)
		}
	}
	for _, key := range []string{"LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "DropInPaths", "NeedDaemonReload"} {
		if _, ok := values[key]; !ok {
			return nil, "", false, errors.New("native loaded unit properties are incomplete")
		}
	}
	reload := values["NeedDaemonReload"]
	if reload != "yes" && reload != "no" {
		return nil, "", false, errors.New("native manager reload state is unknown")
	}
	sort.Strings(stable)
	return values, strings.Join(stable, "\n") + "\n", reload == "yes", nil
}

func nativeUpdateUnitPropertiesRecord(raw []byte) (map[string]string, string, bool, error) {
	values, loaded, pending, err := nativeUpdateUnitPropertyLines(raw)
	if err != nil {
		return nil, "", false, err
	}
	if values["LoadState"] == "loaded" {
		for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
			if _, exists := values[key]; !exists {
				return nil, "", false, fmt.Errorf("native loaded service omits required property %s", key)
			}
		}
	}
	return values, loaded, pending, nil
}

var nativeUpdateRelationUnit = regexp.MustCompile(`^([a-zA-Z0-9:_.@-]|\\x[0-9a-fA-F]{2})+\.(service|socket|device|mount|automount|swap|target|path|timer|slice|scope)$`)

// systemctl show lists the peers of each dependency edge in arbitrary order.
// All other properties retain their original serialization, including ExecStart,
// Environment and the order in which drop-ins are applied.
func nativeUpdateCanonicalRelations(loaded string) (string, error) {
	lines := strings.Split(strings.TrimSuffix(loaded, "\n"), "\n")
	for i, line := range lines {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "After", "Before", "Requires", "Wants", "BindsTo", "PartOf":
		default:
			continue
		}
		if value == "" {
			continue
		}
		units := strings.SplitN(value, " ", 4097)
		if len(units) > 4096 {
			return "", errors.New("native systemd dependency list exceeds its bound")
		}
		sort.Strings(units)
		for j, unit := range units {
			if len(unit) > 255 || strings.HasPrefix(unit, "@") || !nativeUpdateRelationUnit.MatchString(unit) || (j > 0 && unit == units[j-1]) {
				return "", errors.New("native systemd dependency contains an ambiguous or duplicate unit")
			}
		}
		lines[i] = key + "=" + strings.Join(units, " ")
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func nativeObservedUnitProperties(raw []byte, plan *nativePayloadObservationInputs) (map[string]string, string, bool, error) {
	values, loaded, pending, err := nativeUpdateUnitPropertiesRecord(raw)
	if err == nil && plan != nil && plan.canonicalSystemdRelations {
		loaded, err = nativeUpdateCanonicalRelations(loaded)
	}
	return values, loaded, pending, err
}

func nativeUpdateUnitPath(name string) bool {
	if name == "" || path.Clean(name) != name || strings.ContainsAny(name, " \t\r\n\x00\\\"") {
		return false
	}
	for _, prefix := range []string{"/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/", "/usr/local/lib/systemd/system/"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
func nativeUpdateIdenticalUnitReplacement(plan *nativeUpdatePreparation, unit, name string) bool {
	// Unrelated administrator parts require no package snapshot. Preserve the
	// inexpensive name rejection before any immutable archive copying.
	if plan == nil || !nativeObservationUnitReplacementPath(unit, name) {
		return false
	}
	return nativeUpdateIdenticalUnitReplacementInputs(nativeObservationInputsForUpdate(plan), unit, name)
}

func nativeObservationUnitReplacementPath(unit, name string) bool {
	expected := map[string]string{"syswarden-core.service": "/usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf", "syswarden-firewall.service": "/usr/lib/systemd/system/syswarden-firewall.service.d/10-syswarden-wireguard-ordering.conf"}
	return expected[unit] == name
}

func nativeUpdateIdenticalUnitReplacementInputs(plan *nativePayloadObservationInputs, unit, name string) bool {
	if plan == nil || !nativeObservationUnitReplacementPath(unit, name) {
		return false
	}
	old, ok := nativeUpdateArchiveMember(plan.Source.Archive, strings.TrimPrefix(name, "/"))
	next, found := nativeUpdateArchiveMember(plan.Candidate.Archive, strings.TrimPrefix(name, "/"))
	return ok && found && old.Kind == "file" && next.Kind == "file" && old.Mode == next.Mode && old.Size == next.Size && validSHA256(old.SHA256) && old.SHA256 == next.SHA256
}
func nativeUpdateStableDirectoryIdentity(info os.FileInfo) apkTransitionIdentity {
	id := apkTransitionStat(info.Sys().(*syscall.Stat_t))
	id.Links = 0
	id.Size = 0
	id.ModifiedSec = 0
	id.ModifiedNS = 0
	id.ChangedSec = 0
	id.ChangedNS = 0
	return id
}
func captureNativeUpdateUnitDefinition(ctx context.Context, reader *nativeOpenRCRead, plan *nativeUpdatePreparation, unit, loaded string, values map[string]string) (nativeUpdateUnitDefinition, error) {
	return captureNativeUpdateUnitDefinitionInputs(ctx, reader, nativeObservationInputsForUpdate(plan), unit, loaded, values)
}

func captureNativeUpdateUnitDefinitionInputs(ctx context.Context, reader *nativeOpenRCRead, plan *nativePayloadObservationInputs, unit, loaded string, values map[string]string) (nativeUpdateUnitDefinition, error) {
	result := nativeUpdateUnitDefinition{Unit: unit, LoadedSHA256: apkTransitionDigest([]byte(loaded))}
	if values["LoadState"] != "loaded" {
		return result, errors.New("native update requires a loaded or absent service definition")
	}
	names := append([]string{values["FragmentPath"]}, strings.Fields(values["DropInPaths"])...)
	if len(names) > 65 {
		return result, errors.New("native unit definition inventory exceeds bound")
	}
	seen := map[string]bool{}
	directories := map[string]bool{}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if !nativeUpdateUnitPath(name) || seen[name] {
			return result, errors.New("native manager-reported unit path is unsafe or duplicated")
		}
		seen[name] = true
		relative := strings.TrimPrefix(name, "/")
		raw, err := reader.file(relative, 1<<20)
		if err != nil {
			return result, err
		}
		identity := apkTransitionStat(reader.proofs[relative].identity.Sys().(*syscall.Stat_t))
		replacement := nativeUpdateIdenticalUnitReplacementInputs(plan, unit, name)
		if replacement {
			identity.Device = 0
			identity.Inode = 0
			identity.ModifiedSec = 0
			identity.ModifiedNS = 0
			identity.ChangedSec = 0
			identity.ChangedNS = 0
		}
		result.Parts = append(result.Parts, nativeUpdateUnitPart{name, apkTransitionDigest(raw), identity, replacement})
		directory := path.Dir(relative)
		if !directories[directory] {
			entries, err := reader.entries(directory)
			if err != nil {
				return result, err
			}
			record := nativeUpdateUnitDirectory{Path: "/" + directory, Identity: nativeUpdateStableDirectoryIdentity(reader.proofs[directory+"/"].identity)}
			for _, entry := range entries {
				record.Members = append(record.Members, entry.Name())
			}
			sort.Strings(record.Members)
			result.Directories = append(result.Directories, record)
			directories[directory] = true
		}
	}
	sort.Slice(result.Directories, func(i, j int) bool { return result.Directories[i].Path < result.Directories[j].Path })
	return result, ctx.Err()
}

func observeNativeUpdateUnitInputs(ctx context.Context, plan *nativePayloadObservationInputs, unit string) (_ string, definition *nativeUpdateUnitDefinition, pending bool, result error) {
	raw, err := nativeUpdateReadUnitProperties(ctx, unit, nativeUpdateReadCommand)
	if err != nil {
		return "", nil, false, err
	}
	values, loaded, pending, err := nativeObservedUnitProperties(raw, plan)
	if err != nil {
		return "", nil, false, err
	}
	if pending && unit != "syswarden-core.service" && unit != "syswarden-firewall.service" {
		return "", nil, false, errors.New("unrelated service has pending manager reload")
	}
	if values["LoadState"] == "not-found" {
		if pending || values["FragmentPath"] != "" || values["DropInPaths"] != "" {
			return "", nil, false, errors.New("absent service has unexpected definition or reload state")
		}
		return loaded, nil, false, nil
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return "", nil, false, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	record, err := captureNativeUpdateUnitDefinitionInputs(ctx, reader, plan, unit, loaded, values)
	if err != nil {
		return "", nil, false, err
	}
	return loaded, &record, pending, nil
}
func attestNativeUpdateUnitEvidence(original, current nativeUpdateObservation, after bool) error {
	if len(original.ServiceReloadPending) != 0 || !reflect.DeepEqual(original.ServiceDefinitions, current.ServiceDefinitions) {
		return errors.New("native update loaded or on-disk service definition differs from original review")
	}
	previous := ""
	for _, unit := range current.ServiceReloadPending {
		if !after || unit <= previous || (unit != "syswarden-core.service" && unit != "syswarden-firewall.service") {
			return errors.New("native update has an unreviewed manager reload condition")
		}
		approved := false
		for _, definition := range original.ServiceDefinitions {
			if definition.Unit == unit {
				for _, part := range definition.Parts {
					approved = approved || part.PackageReplacement
				}
			}
		}
		if !approved {
			return errors.New("manager reload condition lacks an identical approved package definition replacement")
		}
		previous = unit
	}
	return nil
}

// Watch original manager-reported files and their ancestry before revalidation.
// Administrator definitions have no mutation allowance. Only signed identical
// package definition replacement and its bounded native temporary names differ.
func (m *nativeUpdateMonitor) watchServiceDefinitions(ctx context.Context, plan *nativeUpdatePreparation, upgrading bool) error {
	return m.watchServiceDefinitionsAt(ctx, plan, upgrading, "/")
}

func (m *nativeUpdateMonitor) watchServiceDefinitionsAt(ctx context.Context, plan *nativeUpdatePreparation, upgrading bool, root string) error {
	if plan == nil {
		return errors.New("native service watch lacks original observation inputs")
	}
	return m.watchNativePayloadServiceDefinitionsAt(ctx, nativeObservationInputsForUpdate(plan), plan.Original, upgrading, root)
}

func (m *nativeUpdateMonitor) watchNativePayloadServiceDefinitionsAt(ctx context.Context, plan *nativePayloadObservationInputs, original nativeUpdateObservation, upgrading bool, root string) error {
	if ctx == nil || plan == nil || m == nil || m.fd < 0 || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("native service watch custody is incomplete")
	}
	if m.nativeEvents == nil {
		m.nativeEvents = map[int]nativeUpdateWatchAllowance{}
	}
	files := map[string]bool{}
	directories := map[string]bool{}
	direct := map[string]bool{}
	protected := map[string]map[string]bool{}
	owned := map[string]bool{}
	for _, definition := range original.ServiceDefinitions {
		for _, part := range definition.Parts {
			if !nativeUpdateUnitPath(part.Path) {
				return errors.New("native service watch path is invalid")
			}
			replacement := nativeUpdateIdenticalUnitReplacementInputs(plan, definition.Unit, part.Path)
			if replacement != part.PackageReplacement {
				return errors.New("native service watch replacement authority differs")
			}
			files[part.Path] = replacement
			direct[path.Dir(part.Path)] = true
			for child := part.Path; child != "/"; child = path.Dir(child) {
				parent := path.Dir(child)
				directories[parent] = true
				if protected[parent] == nil {
					protected[parent] = map[string]bool{}
				}
				protected[parent][path.Base(child)] = true
			}
			if replacement {
				for node := part.Path; node != "/"; node = path.Dir(node) {
					owned[node] = true
				}
			}
		}
	}
	mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DONT_FOLLOW)
	add := func(name string, directory bool, allow nativeUpdateWatchAllowance) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(m.filters)+len(m.nativeEvents) >= 4096 {
			return errors.New("native service watch inventory exceeds bound")
		}
		flags := mask
		if directory {
			flags |= unix.IN_ONLYDIR
		}
		wd, err := unix.InotifyAddWatch(m.fd, filepath.Join(root, strings.TrimPrefix(name, "/")), flags)
		if err != nil {
			return err
		}
		if filter, existing := m.filters[wd]; existing {
			// Existing administrator watches keep their stricter authority.
			// A selective ancestor watch must also cover every new unit path.
			if !directory || direct[name] {
				m.filters[wd] = nil
			} else if filter != nil {
				for child := range protected[name] {
					filter[child] = true
				}
			}
			return nil
		}
		if _, existing := m.nativeEvents[wd]; existing {
			return errors.New("native service watch overlaps another native authority")
		}
		m.nativeEvents[wd] = allow
		return nil
	}
	for directory := range directories {
		allow := nativeUpdateWatchAllowance{}
		if !direct[directory] {
			allow.ObservedNames = protected[directory]
		}
		if upgrading {
			allow.ChildMetadata = map[string]bool{}
			allow.Metadata = owned[directory]
			allow.Names = map[string]bool{}
			for node := range owned {
				if path.Dir(node) == directory {
					allow.ChildMetadata[path.Base(node)] = true
				}
			}
			for file, replacement := range files {
				if replacement && path.Dir(file) == directory {
					allow.Names[path.Base(file)] = true
					for _, suffix := range []string{".dpkg-new", ".dpkg-old", ".dpkg-tmp", ".rpmnew", ".rpmsave", ".rpmorig"} {
						allow.Names[path.Base(file)+suffix] = true
					}
				}
			}
		}
		if err := add(directory, true, allow); err != nil {
			return err
		}
	}
	for name, replacement := range files {
		allow := nativeUpdateWatchAllowance{}
		if upgrading && replacement {
			allow.Metadata = true
			allow.Retire = true
		}
		if err := add(name, false, allow); err != nil {
			return err
		}
	}
	return m.Revalidate(ctx)
}
