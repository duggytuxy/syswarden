//go:build linux

package wireguardstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// LineageRetirementArchiveDirectoryName is inert storage, not a service
// override. Only a dedicated lineage host observer may exclude this exact
// namespace after the filesystem engine has validated its complete membership.
const LineageRetirementArchiveDirectoryName = ".syswarden-wg-lineage-retired-v1"
const LineageRetirementIntentPath = "/etc/wireguard/.syswarden-lineage-retirement-v1.intent.json"
const MaxLineageRetirementGenerations = 16

// LineageRetirementRecord maps an immutable original identity to one fixed
// same-parent-filesystem capsule. It never contains configuration/key bytes.
type LineageRetirementRecord struct {
	Original    Artifact `json:"original"`
	ArchivePath string   `json:"archive_path"`
	Archived    bool     `json:"archived"`
}

type LineageRetirementDirectory struct {
	Path           string `json:"path"`
	Present        bool   `json:"present"`
	Mode           uint32 `json:"mode"`
	UID            uint32 `json:"uid"`
	GID            uint32 `json:"gid"`
	Device         uint64 `json:"device"`
	Inode          uint64 `json:"inode"`
	FilesystemUUID string `json:"filesystem_uuid,omitempty"`
}

type LineageRetirementCapsule struct {
	Generation  int      `json:"generation"`
	GraphSHA256 string   `json:"graph_sha256"`
	Directory   string   `json:"directory"`
	Intent      Artifact `json:"intent"`
	Completion  Artifact `json:"completion"`
}

// LineageRetirementSnapshot reports custody only. Native runtime absence and
// service exclusion must be separately retained by the caller's guarded host
// operation; historical completion never authorizes fresh runtime activation.
type LineageRetirementSnapshot struct {
	Schema            string                       `json:"schema"`
	State             string                       `json:"state"`
	Phase             int                          `json:"phase"`
	Generation        int                          `json:"generation"`
	GraphSHA256       string                       `json:"graph_sha256"`
	Source            ServerConfigurationIdentity  `json:"source"`
	Target            ServerConfigurationIdentity  `json:"target"`
	ServiceManager    string                       `json:"service_manager"`
	Records           []LineageRetirementRecord    `json:"records"`
	Directories       []LineageRetirementDirectory `json:"directories"`
	Intent            *Artifact                    `json:"intent,omitempty"`
	Completion        *Artifact                    `json:"completion,omitempty"`
	CompletedCapsules []LineageRetirementCapsule   `json:"completed_capsules"`
}

const lineagePreparedPath = "/etc/wireguard/.syswarden-lineage-retirement-v1.prepared.json"
const lineageSchema = "syswarden-wireguard-lineage-retirement-v1"

var lineageRetirementFault = func(string) error { return nil }
var lineageRetirementSync = func(file *os.File) error { return file.Sync() }

// The graph contains only exact identities, never secret configuration bytes.
// Its digest determines every destination; callers cannot select paths.
type lineageGraph struct {
	Schema         string                       `json:"schema"`
	Generation     int                          `json:"generation"`
	Source         ServerConfigurationIdentity  `json:"source"`
	Target         ServerConfigurationIdentity  `json:"target"`
	ServiceManager string                       `json:"service_manager"`
	Originals      []Artifact                   `json:"originals"`
	Parents        []LineageRetirementDirectory `json:"parents"`
	Previous       []LineageRetirementCapsule   `json:"previous"`
}
type lineageIntent struct {
	Schema         string       `json:"schema"`
	ApprovalSHA256 string       `json:"approval_sha256"`
	GraphSHA256    string       `json:"graph_sha256"`
	Graph          lineageGraph `json:"graph"`
}
type lineagePrepared struct {
	Schema      string                       `json:"schema"`
	Intent      Artifact                     `json:"intent"`
	Directories []LineageRetirementDirectory `json:"directories"`
}
type lineageCompletion struct {
	Schema      string   `json:"schema"`
	GraphSHA256 string   `json:"graph_sha256"`
	Intent      Artifact `json:"intent"`
	Prepared    Artifact `json:"prepared"`
}
type lineageInspection struct {
	snapshot         LineageRetirementSnapshot
	intent           lineageIntent
	prepared         *lineagePrepared
	preparedArtifact *Artifact
}

var lineageParents = []string{"/etc/wireguard", "/etc/wireguard/clients", "/etc/sysctl.d", "/etc/conf.d", "/etc/systemd/system"}

func lineageHash(value any) (string, error) {
	wire, err := policyCanonical(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(wire)
	return hex.EncodeToString(sum[:]), nil
}
func lineageLeaf(generation int, digest string) string {
	return fmt.Sprintf("generation-%02d-%s", generation, digest)
}
func lineageCapsule(parent string, generation int, digest string) string {
	return filepath.Join(parent, LineageRetirementArchiveDirectoryName, lineageLeaf(generation, digest))
}
func lineageMain(intent lineageIntent) string {
	return lineageCapsule("/etc/wireguard", intent.Graph.Generation, intent.GraphSHA256)
}
func lineageDestination(intent lineageIntent, index int) string {
	return filepath.Join(lineageCapsule(filepath.Dir(intent.Graph.Originals[index].Path), intent.Graph.Generation, intent.GraphSHA256), fmt.Sprintf("record-%02d", index))
}
func lineageDirectory(root, path string, uid, gid uint32) (LineageRetirementDirectory, error) {
	result := LineageRetirementDirectory{Path: path}
	dir, err := openPinnedDirectory(root, path, uid, gid)
	if errors.Is(err, unix.ENOENT) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer dir.file.Close()
	info, err := dir.file.Stat()
	if err != nil {
		return result, err
	}
	stat, err := statIdentity(info)
	if err != nil {
		return result, err
	}
	uuid, err := CaptureFilesystemUUID(dir.file)
	if err != nil {
		return result, err
	}
	result.Present = true
	result.Mode = uint32(info.Mode().Perm())
	result.UID = stat.Uid
	result.GID = stat.Gid
	result.Device = uint64(stat.Dev)
	result.Inode = stat.Ino
	result.FilesystemUUID = uuid
	return result, nil
}
func lineageSameDirectory(a, b LineageRetirementDirectory) bool {
	return a.Path == b.Path && a.Present == b.Present && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.Inode == b.Inode && sameFilesystemIdentity(a.Device, a.FilesystemUUID, b.Device, b.FilesystemUUID)
}
func lineageNames(root, path string, uid, gid uint32, limit int) ([]string, error) {
	dir, err := openPinnedDirectory(root, path, uid, gid)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.file.Close()
	names, err := dir.file.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > limit {
		return nil, fmt.Errorf("lineage directory inventory exceeds its bound")
	}
	sort.Strings(names)
	return names, nil
}
func lineageRequireAbsent(root string, paths ...string) error {
	for _, path := range paths {
		present, err := inventoryLogicalExists(root, path)
		if err != nil || present {
			return errors.Join(fmt.Errorf("WireGuard lineage retirement requires absent active state or transaction debt: %s", path), err)
		}
	}
	return nil
}
func lineageUnboundOriginalsAbsent(root string, graph lineageGraph) error {
	bound := map[string]bool{}
	for _, record := range graph.Originals {
		bound[record.Path] = true
	}
	for _, manager := range []string{"openrc", "systemd"} {
		for _, path := range lineageGraphPaths(true, manager) {
			if !bound[path] {
				if err := lineageRequireAbsent(root, path); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func lineageInactive(root string) error {
	if err := policyOtherTransactionsAbsent(root); err != nil {
		return err
	}
	paths := append([]string{ManifestPath, LegacyMigrationPath, legacyMigrationStage, ForwardingTransitionPath, OpenRCServiceLinkPath}, canonicalArtifactPaths[:]...)
	paths = append(paths, policyTransitionPendingPaths[:]...)
	paths = append(paths, OpenRCPolicyFencePath, OpenRCPolicyFenceStagePath, OpenRCPolicyFencePreparedPath, SystemdPolicyFencePath, SystemdPolicyFenceStagePath, SystemdPolicyFencePreparedPath)
	return lineageRequireAbsent(root, paths...)
}
func lineageGraphPaths(predecessor bool, manager string) []string {
	paths := []string{PolicyTransitionReceiptPath, PolicyTransitionServerArchivePath, PolicyTransitionManifestArchivePath}
	if predecessor {
		paths = append(paths, LegacyMigrationReceiptPath, LegacyMigrationBackupPath(ServerConfigurationPath), LegacyMigrationBackupPath(ClientConfigurationPath), LegacyMigrationBackupPath(ForwardingConfigurationPath), legacyMigrationOriginal)
	}
	switch manager {
	case "openrc":
		paths = append(paths, OpenRCPolicyFenceIntentPath, OpenRCPolicyFenceReceiptPath, OpenRCPolicyFenceArchivePath)
	case "systemd":
		paths = append(paths, SystemdPolicyFenceIntentPath, SystemdPolicyFenceReceiptPath, SystemdPolicyFenceArchivePath)
	}
	return paths
}

// Validate the original schemas again at their mapped locations. A capsule name
// or a new envelope alone cannot establish ownership of older private records.
func lineageValidateEvidence(graph lineageGraph, wires [][]byte, uid, gid uint32) error {
	if len(graph.Originals) < 3 || len(wires) != len(graph.Originals) {
		return fmt.Errorf("incomplete retired lineage graph")
	}
	var record policyTransitionRecord
	if err := policyDecode(wires[0], &record); err != nil {
		return err
	}
	intent := record.Intent
	if err := validatePolicyIntent(intent, uid, gid); err != nil {
		return err
	}
	if err := validatePolicyRecord(record, intent, uid, gid); err != nil {
		return err
	}
	paths := lineageGraphPaths(len(intent.Predecessor) != 0, graph.ServiceManager)
	if len(paths) != len(graph.Originals) || graph.Source != intent.Source || graph.Target != intent.Target {
		return fmt.Errorf("lineage does not bind its original policy generation")
	}
	for index, path := range paths {
		if graph.Originals[index].Path != path || !validPlannedOrExactArtifact(graph.Originals[index], path, uid, gid) || graph.Originals[index].Inode == 0 {
			return fmt.Errorf("invalid original lineage identity")
		}
	}
	if !sameArtifact(graph.Originals[1], policyArtifactAt(intent.OriginalArtifacts[0], paths[1])) || !sameArtifact(graph.Originals[2], policyArtifactAt(intent.ManifestArtifact, paths[2])) || string(wires[2]) != intent.ManifestContent {
		return fmt.Errorf("retired policy source differs from its original commitment")
	}
	source, err := ParseServerConfiguration(wires[1])
	if err != nil || source != intent.Source {
		return fmt.Errorf("retired source configuration identity changed")
	}
	targetWire, err := ScopedServerConfiguration(wires[1])
	if err != nil {
		return err
	}
	target, err := ParseServerConfiguration(targetWire)
	if err != nil || target != intent.Target || plannedArtifact(ServerConfigurationPath, targetWire, uid, gid).SHA256 != intent.TargetSHA256 {
		return fmt.Errorf("retired successor configuration changed")
	}
	offset := 3
	if len(intent.Predecessor) != 0 {
		var journal legacyMigrationJournal
		for index, expected := range intent.Predecessor {
			actual := graph.Originals[offset+index]
			if !sameArtifact(actual, expected) {
				return fmt.Errorf("retired predecessor identity changed")
			}
			if index == 0 {
				journal, err = decodeLegacyMigration(wires[offset], uid, gid)
				if err != nil || journal.Token != intent.Source.OwnershipToken || journal.ServerSHA256 != intent.Manifest.Artifacts[0].SHA256 || journal.Original[1].SHA256 != intent.Manifest.Artifacts[1].SHA256 {
					return errors.Join(fmt.Errorf("retired predecessor does not bind the owned generation"), err)
				}
			} else if index < 4 {
				original := journal.Original[index-1]
				original.Path, original.Device, original.Inode = actual.Path, 0, 0
				if !artifactMatchesPlan(actual, original) {
					return fmt.Errorf("retired predecessor backup changed")
				}
			} else if !sameArtifact(actual, policyArtifactAt(journal.Original[0], actual.Path)) {
				return fmt.Errorf("retired predecessor original changed")
			}
		}
		offset += 5
	}
	if graph.ServiceManager == "" {
		if offset != len(paths) {
			return fmt.Errorf("unbound retired service manager")
		}
		return nil
	}
	if graph.ServiceManager != "openrc" && graph.ServiceManager != "systemd" {
		return fmt.Errorf("unknown retired service manager")
	}
	// Both historical fence schemas have identical fields, but their schema and
	// exact fence content remain manager-specific and are never reinterpreted.
	var fenceIntent openRCPolicyFenceIntent
	var prepared openRCPolicyFencePrepared
	if err := policyDecode(wires[offset], &fenceIntent); err != nil {
		return err
	}
	if err := policyDecode(wires[offset+1], &prepared); err != nil {
		return err
	}
	intentSchema, preparedSchema, fencePath, fenceContent := openRCPolicyFenceIntentSchema, openRCPolicyFencePreparedSchema, OpenRCPolicyFencePath, OpenRCPolicyFenceContent
	if graph.ServiceManager == "systemd" {
		intentSchema, preparedSchema, fencePath, fenceContent = systemdPolicyFenceIntentSchema, systemdPolicyFencePreparedSchema, SystemdPolicyFencePath, SystemdPolicyFenceContent
	}
	if fenceIntent.Schema != intentSchema || prepared.Schema != preparedSchema || !wireGuardOwnershipTokenPattern.MatchString(fenceIntent.ApprovalSHA256) || !sameArtifact(fenceIntent.SourceManifest, intent.ManifestArtifact) || fenceIntent.TargetServerSHA256 != intent.TargetSHA256 || !sameArtifact(prepared.Intent, graph.Originals[offset]) || !validPlannedOrExactArtifact(prepared.Fence, fencePath, uid, gid) || prepared.Fence.Inode == 0 || !sameArtifact(graph.Originals[offset+2], policyArtifactAt(prepared.Fence, paths[offset+2])) || string(wires[offset+2]) != fenceContent {
		return fmt.Errorf("retired service fence does not bind the exact policy generation")
	}
	return nil
}

func lineageBasePaths(originals []Artifact) []string {
	set := map[string]bool{}
	for _, record := range originals {
		parent := filepath.Dir(record.Path)
		set[parent] = true
		set[filepath.Join(parent, LineageRetirementArchiveDirectoryName)] = true
	}
	paths := make([]string, 0, len(set))
	for path := range set {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
func lineageAllDirectoryPaths(intent lineageIntent) []string {
	paths := lineageBasePaths(intent.Graph.Originals)
	set := map[string]bool{}
	for _, record := range intent.Graph.Originals {
		set[lineageCapsule(filepath.Dir(record.Path), intent.Graph.Generation, intent.GraphSHA256)] = true
	}
	for path := range set {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
func lineageSameCapsules(actual, bound []LineageRetirementCapsule) bool {
	if len(actual) != len(bound) {
		return false
	}
	for index, current := range actual {
		expected := bound[index]
		if current.Generation != expected.Generation || current.GraphSHA256 != expected.GraphSHA256 || current.Directory != expected.Directory || !sameArtifact(current.Intent, expected.Intent) || !sameArtifact(current.Completion, expected.Completion) {
			return false
		}
	}
	return true
}

func lineageValidateGraph(intent lineageIntent, previous []LineageRetirementCapsule, uid, gid uint32) error {
	graph := intent.Graph
	digest, err := lineageHash(graph)
	if err != nil || intent.Schema != lineageSchema+"-intent" || graph.Schema != lineageSchema+"-graph" || intent.GraphSHA256 != digest || !wireGuardOwnershipTokenPattern.MatchString(intent.ApprovalSHA256) || graph.Generation != len(previous)+1 || graph.Generation > MaxLineageRetirementGenerations || !lineageSameCapsules(previous, graph.Previous) {
		return fmt.Errorf("invalid or discontinuous lineage retirement intent")
	}
	if len(graph.Originals) < 3 || len(graph.Originals) > 11 {
		return fmt.Errorf("lineage graph exceeds its record bound")
	}
	if graph.ServiceManager != "" && graph.ServiceManager != "openrc" && graph.ServiceManager != "systemd" {
		return fmt.Errorf("unknown lineage service manager")
	}
	fenceCount := 0
	if graph.ServiceManager != "" {
		fenceCount = 3
	}
	predecessor := len(graph.Originals) == 8+fenceCount
	originalPaths := lineageGraphPaths(predecessor, graph.ServiceManager)
	if len(originalPaths) != len(graph.Originals) {
		return fmt.Errorf("invalid lineage record inventory")
	}
	for index, path := range originalPaths {
		if graph.Originals[index].Path != path {
			return fmt.Errorf("lineage record escapes its fixed original paths")
		}
	}
	paths := lineageBasePaths(graph.Originals)
	if len(paths) != len(graph.Parents) {
		return fmt.Errorf("lineage parent inventory is incomplete")
	}
	for index, parent := range graph.Parents {
		if parent.Path != paths[index] || parent.UID != uid && parent.Present || parent.GID != gid && parent.Present || parent.Present && (parent.Mode&0022 != 0 || parent.Inode == 0) {
			return fmt.Errorf("invalid lineage parent identity")
		}
		allowed := false
		for _, path := range lineageParents {
			if parent.Path == path || parent.Path == filepath.Join(path, LineageRetirementArchiveDirectoryName) {
				allowed = true
			}
		}
		if !allowed {
			return fmt.Errorf("lineage parent escapes its fixed namespace")
		}
	}
	return nil
}
func lineageObserveGraph(root string, intent lineageIntent, previous []LineageRetirementCapsule, uid, gid uint32) (lineageInspection, error) {
	var result lineageInspection
	if err := lineageValidateGraph(intent, previous, uid, gid); err != nil {
		return result, err
	}
	result.intent = intent
	s := &result.snapshot
	*s = LineageRetirementSnapshot{Schema: lineageSchema, State: "pending", Generation: intent.Graph.Generation, GraphSHA256: intent.GraphSHA256, Source: intent.Graph.Source, Target: intent.Graph.Target, ServiceManager: intent.Graph.ServiceManager, CompletedCapsules: append([]LineageRetirementCapsule(nil), previous...)}
	main := lineageMain(intent)
	completion, completionWire, err := captureMigrationOptional(root, filepath.Join(main, "complete.json"), uid, gid)
	if err != nil {
		return result, err
	}
	archivedIntent, intentWire, err := captureMigrationOptional(root, filepath.Join(main, "intent.json"), uid, gid)
	if err != nil {
		return result, err
	}
	liveIntent, liveWire, err := captureMigrationOptional(root, LineageRetirementIntentPath, uid, gid)
	if err != nil {
		return result, err
	}
	// A later generation may have its own root intent. It is irrelevant to an
	// already closed capsule, whose original paths may now belong to that generation.
	if completion != nil {
		liveIntent = nil
		liveWire = nil
	}
	if (archivedIntent == nil) == (liveIntent == nil) {
		return result, fmt.Errorf("lineage intent has missing or conflicting custody")
	}
	s.Intent = archivedIntent
	if s.Intent == nil {
		s.Intent = liveIntent
		intentWire = liveWire
	} else {
		s.Phase++
	}
	canonical, err := policyCanonical(intent)
	if err != nil || !bytes.Equal(canonical, intentWire) {
		return result, fmt.Errorf("lineage intent bytes changed")
	}
	archivedPrepared, preparedWire, err := captureMigrationOptional(root, filepath.Join(main, "prepared.json"), uid, gid)
	if err != nil {
		return result, err
	}
	livePrepared, livePreparedWire, err := captureMigrationOptional(root, lineagePreparedPath, uid, gid)
	if err != nil {
		return result, err
	}
	if completion != nil {
		livePrepared = nil
	}
	if archivedPrepared != nil && livePrepared != nil {
		return result, fmt.Errorf("lineage preparation has conflicting custody")
	}
	result.preparedArtifact = archivedPrepared
	if archivedPrepared == nil {
		result.preparedArtifact = livePrepared
		preparedWire = livePreparedWire
	} else {
		s.Phase++
	}
	for _, path := range lineageAllDirectoryPaths(intent) {
		actual, err := lineageDirectory(root, path, uid, gid)
		if err != nil {
			return result, err
		}
		s.Directories = append(s.Directories, actual)
		for _, bound := range intent.Graph.Parents {
			if bound.Path == path && bound.Present && !lineageSameDirectory(actual, bound) {
				return result, fmt.Errorf("lineage parent identity changed")
			}
		}
		if strings.Contains(path, "/"+LineageRetirementArchiveDirectoryName) && actual.Present && actual.Mode != 0700 {
			return result, fmt.Errorf("lineage capsule directory must remain private")
		}
		if actual.Present {
			s.Phase++
		}
	}
	if result.preparedArtifact != nil {
		var prepared lineagePrepared
		if err := policyDecode(preparedWire, &prepared); err != nil {
			return result, err
		}
		if prepared.Schema != lineageSchema+"-prepared" || !sameArtifact(prepared.Intent, policyArtifactAt(*s.Intent, LineageRetirementIntentPath)) || len(prepared.Directories) != len(s.Directories) {
			return result, fmt.Errorf("lineage preparation does not bind its exact intent and directories")
		}
		for index, bound := range prepared.Directories {
			if !bound.Present || !lineageSameDirectory(s.Directories[index], bound) {
				return result, fmt.Errorf("prepared lineage directory identity changed")
			}
		}
		result.prepared = &prepared
		s.Phase++
	}
	wires := make([][]byte, len(intent.Graph.Originals))
	allArchived := true
	for index, original := range intent.Graph.Originals {
		destination := lineageDestination(intent, index)
		archived, wire, err := captureMigrationOptional(root, destination, uid, gid)
		if err != nil {
			return result, err
		}
		var live *Artifact
		var liveWire []byte
		if completion == nil {
			live, liveWire, err = captureMigrationOptional(root, original.Path, uid, gid)
			if err != nil {
				return result, err
			}
		}
		if (archived == nil) == (live == nil) {
			return result, fmt.Errorf("lineage original has missing or conflicting custody")
		}
		actual := archived
		if actual == nil {
			actual = live
			wire = liveWire
			allArchived = false
		} else {
			if !allArchived {
				return result, fmt.Errorf("lineage archive order changed")
			}
			s.Phase++
			if result.prepared == nil {
				return result, fmt.Errorf("lineage moved before immutable directory preparation")
			}
		}
		if !sameArtifact(*actual, policyArtifactAt(original, actual.Path)) {
			return result, fmt.Errorf("lineage bytes or inode changed: %s", original.Path)
		}
		wires[index] = wire
		s.Records = append(s.Records, LineageRetirementRecord{Original: original, ArchivePath: destination, Archived: archived != nil})
	}
	if err := lineageValidateEvidence(intent.Graph, wires, uid, gid); err != nil {
		return result, err
	}
	if archivedPrepared != nil && !allArchived || archivedIntent != nil && archivedPrepared == nil {
		return result, fmt.Errorf("lineage finalization advanced before historical records were archived")
	}
	if completion != nil {
		var record lineageCompletion
		if err := policyDecode(completionWire, &record); err != nil {
			return result, err
		}
		if record.Schema != lineageSchema+"-complete" || record.GraphSHA256 != intent.GraphSHA256 || archivedIntent == nil || archivedPrepared == nil || !allArchived || !sameArtifact(record.Intent, *archivedIntent) || !sameArtifact(record.Prepared, *archivedPrepared) {
			return result, fmt.Errorf("lineage completion lacks exact archived graph")
		}
		s.Completion = completion
		s.State = "complete"
		s.Phase++
	}
	// Exact capsule membership is part of every observation, including repeats.
	for _, directory := range s.Directories {
		if filepath.Base(filepath.Dir(directory.Path)) != LineageRetirementArchiveDirectoryName || !directory.Present {
			continue
		}
		expected := []string{}
		for _, record := range s.Records {
			if record.Archived && filepath.Dir(record.ArchivePath) == directory.Path {
				expected = append(expected, filepath.Base(record.ArchivePath))
			}
		}
		if directory.Path == main {
			if archivedIntent != nil {
				expected = append(expected, "intent.json")
			}
			if archivedPrepared != nil {
				expected = append(expected, "prepared.json")
			}
			if completion != nil {
				expected = append(expected, "complete.json")
			}
		}
		sort.Strings(expected)
		actual, err := lineageNames(root, directory.Path, uid, gid, 16)
		if err != nil || !reflect.DeepEqual(append([]string{}, actual...), expected) {
			return result, errors.Join(fmt.Errorf("lineage capsule membership changed"), err)
		}
	}
	return result, nil
}

func lineageScan(root string, uid, gid uint32) ([]LineageRetirementCapsule, *lineageInspection, error) {
	var complete []LineageRetirementCapsule
	var pending *lineageInspection
	mainNamespace := filepath.Join("/etc/wireguard", LineageRetirementArchiveDirectoryName)
	names, err := lineageNames(root, mainNamespace, uid, gid, MaxLineageRetirementGenerations)
	if err != nil {
		return nil, nil, err
	}
	live, liveWire, err := captureMigrationOptional(root, LineageRetirementIntentPath, uid, gid)
	if err != nil {
		return nil, nil, err
	}
	var active lineageIntent
	if live != nil {
		if err := policyDecode(liveWire, &active); err != nil {
			return nil, nil, err
		}
		// Validate before deriving any lookup path from a possibly corrupted
		// intent. The later scan independently binds its real prior capsules.
		if err := lineageValidateGraph(active, active.Graph.Previous, uid, gid); err != nil {
			return nil, nil, err
		}
		leaf := lineageLeaf(active.Graph.Generation, active.GraphSHA256)
		found := false
		for _, name := range names {
			found = found || name == leaf
		}
		if !found {
			names = append(names, leaf)
			sort.Strings(names)
		}
	}
	allowed := map[string]map[string]bool{}
	for _, name := range names {
		path := filepath.Join(mainNamespace, name, "intent.json")
		actual, wire, err := captureMigrationOptional(root, path, uid, gid)
		if err != nil {
			return nil, nil, err
		}
		var intent lineageIntent
		if actual == nil {
			if live == nil || name != lineageLeaf(active.Graph.Generation, active.GraphSHA256) {
				return nil, nil, fmt.Errorf("orphaned lineage capsule must be preserved")
			}
			intent = active
		} else if err := policyDecode(wire, &intent); err != nil {
			return nil, nil, err
		}
		if name != lineageLeaf(intent.Graph.Generation, intent.GraphSHA256) || pending != nil {
			return nil, nil, fmt.Errorf("ambiguous lineage generation order")
		}
		observed, err := lineageObserveGraph(root, intent, complete, uid, gid)
		if err != nil {
			return nil, nil, err
		}
		for _, original := range intent.Graph.Originals {
			namespace := filepath.Join(filepath.Dir(original.Path), LineageRetirementArchiveDirectoryName)
			if allowed[namespace] == nil {
				allowed[namespace] = map[string]bool{}
			}
			allowed[namespace][name] = true
		}
		if observed.snapshot.State == "complete" {
			complete = append(complete, LineageRetirementCapsule{Generation: intent.Graph.Generation, GraphSHA256: intent.GraphSHA256, Directory: lineageMain(intent), Intent: *observed.snapshot.Intent, Completion: *observed.snapshot.Completion})
		} else {
			pending = &observed
		}
	}
	for _, parent := range lineageParents {
		namespace := filepath.Join(parent, LineageRetirementArchiveDirectoryName)
		directory, err := lineageDirectory(root, namespace, uid, gid)
		if err != nil {
			return nil, nil, err
		}
		if !directory.Present {
			continue
		}
		if directory.Mode != 0700 || allowed[namespace] == nil {
			return nil, nil, fmt.Errorf("unbound lineage archive namespace must be preserved")
		}
		entries, err := lineageNames(root, namespace, uid, gid, MaxLineageRetirementGenerations)
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range entries {
			if !allowed[namespace][entry] {
				return nil, nil, fmt.Errorf("unexpected lineage archive generation")
			}
		}
	}
	if pending == nil {
		if err := lineageRequireAbsent(root, LineageRetirementIntentPath, lineagePreparedPath); err != nil {
			return nil, nil, err
		}
	}
	return complete, pending, nil
}

func lineageInspect(root string, uid, gid uint32) (lineageInspection, error) {
	complete, pending, err := lineageScan(root, uid, gid)
	if err != nil {
		return lineageInspection{}, err
	}
	if pending != nil {
		if err := lineageUnboundOriginalsAbsent(root, pending.intent.Graph); err != nil {
			return *pending, err
		}
		if err := lineageInactive(root); err != nil {
			return *pending, err
		}
		return *pending, nil
	}
	result := lineageInspection{snapshot: LineageRetirementSnapshot{Schema: lineageSchema, State: "absent", CompletedCapsules: complete}}
	receipt, _, err := captureMigrationOptional(root, PolicyTransitionReceiptPath, uid, gid)
	if err != nil {
		return result, err
	}
	if receipt == nil {
		if err := lineageRequireAbsent(root, PolicyTransitionServerArchivePath, PolicyTransitionManifestArchivePath); err != nil {
			return result, err
		}
		if len(complete) > 0 {
			if err := lineageUnboundOriginalsAbsent(root, lineageGraph{}); err != nil {
				return result, err
			}
			if err := lineageInactive(root); err != nil {
				return result, err
			}
			last := complete[len(complete)-1]
			_, wire, err := captureLogical(root, filepath.Join(last.Directory, "intent.json"), uid, gid, maximumOwnedArtifactBytes)
			if err != nil {
				return result, err
			}
			var intent lineageIntent
			if err := policyDecode(wire, &intent); err != nil {
				return result, err
			}
			return lineageObserveGraph(root, intent, complete[:len(complete)-1], uid, gid)
		}
		return result, nil
	}
	if err := lineageInactive(root); err != nil {
		return result, err
	}
	if len(complete) >= MaxLineageRetirementGenerations {
		return result, fmt.Errorf("lineage retirement generation limit reached; preserve all evidence")
	}
	transition, err := inspectPolicyTransition(root, uid, gid, true)
	if err != nil || !transition.Complete {
		return result, errors.Join(fmt.Errorf("lineage retirement requires completed owned policy history"), err)
	}
	manager := ""
	for _, candidate := range []struct {
		name  string
		paths []string
	}{{"openrc", []string{OpenRCPolicyFenceIntentPath, OpenRCPolicyFenceReceiptPath, OpenRCPolicyFenceArchivePath}}, {"systemd", []string{SystemdPolicyFenceIntentPath, SystemdPolicyFenceReceiptPath, SystemdPolicyFenceArchivePath}}} {
		found := 0
		for _, path := range candidate.paths {
			present, err := inventoryLogicalExists(root, path)
			if err != nil {
				return result, err
			}
			if present {
				found++
			}
		}
		if found > 0 {
			if manager != "" || found != 3 {
				return result, fmt.Errorf("ambiguous retired service fence")
			}
			manager = candidate.name
		}
	}
	graph := lineageGraph{Schema: lineageSchema + "-graph", Generation: len(complete) + 1, Source: transition.Source, Target: transition.Target, ServiceManager: manager, Previous: append([]LineageRetirementCapsule(nil), complete...)}
	var wires [][]byte
	for _, path := range lineageGraphPaths(len(transition.intent.Predecessor) != 0, manager) {
		record, wire, err := captureLogical(root, path, uid, gid, maximumOwnedArtifactBytes)
		if err != nil {
			return result, err
		}
		graph.Originals = append(graph.Originals, record)
		wires = append(wires, wire)
	}
	if err := lineageValidateEvidence(graph, wires, uid, gid); err != nil {
		return result, err
	}
	for _, path := range lineageBasePaths(graph.Originals) {
		directory, err := lineageDirectory(root, path, uid, gid)
		if err != nil {
			return result, err
		}
		graph.Parents = append(graph.Parents, directory)
	}
	digest, err := lineageHash(graph)
	if err != nil {
		return result, err
	}
	result.intent = lineageIntent{Schema: lineageSchema + "-intent", GraphSHA256: digest, Graph: graph}
	s := &result.snapshot
	s.State = "ready"
	s.Generation = graph.Generation
	s.GraphSHA256 = digest
	s.Source = graph.Source
	s.Target = graph.Target
	s.ServiceManager = manager
	for index, record := range graph.Originals {
		s.Records = append(s.Records, LineageRetirementRecord{Original: record, ArchivePath: lineageDestination(result.intent, index)})
	}
	for _, path := range lineageAllDirectoryPaths(result.intent) {
		directory, err := lineageDirectory(root, path, uid, gid)
		if err != nil {
			return result, err
		}
		s.Directories = append(s.Directories, directory)
	}
	return result, nil
}

// InspectLineageRetirement is read-only even for absent, malformed or partial
// archives. A complete result describes custody, never current runtime access.
func InspectLineageRetirement(root string, uid, gid uint32) (LineageRetirementSnapshot, error) {
	first, err := lineageInspect(root, uid, gid)
	if err != nil {
		return first.snapshot, err
	}
	second, err := lineageInspect(root, uid, gid)
	if err != nil || !reflect.DeepEqual(first.snapshot, second.snapshot) {
		return LineageRetirementSnapshot{}, errors.Join(fmt.Errorf("lineage retirement changed during inspection"), err)
	}
	return second.snapshot, nil
}

// RefusePendingLineageRetirement also validates every completed capsule before
// ordinary operations. Old namespaces cannot hide orphaned or replaced records.
func RefusePendingLineageRetirement(root string) error {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), root)
	info, err := file.Stat()
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	stat, err := statIdentity(info)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("lineage root is not protected")
	}
	_, pending, err := lineageScan(root, stat.Uid, stat.Gid)
	if err != nil {
		return err
	}
	if pending != nil {
		return fmt.Errorf("WireGuard lineage retirement is pending; preserve all private recovery evidence and review continuation")
	}
	return nil
}

func lineageCheck(root string, expected LineageRetirementSnapshot, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return fmt.Errorf("lineage retirement requires retained host custody")
	}
	if err := guard(); err != nil {
		return err
	}
	return lineageCheckFiles(root, expected, uid, gid)
}

func lineageCheckFiles(root string, expected LineageRetirementSnapshot, uid, gid uint32) error {
	current, err := InspectLineageRetirement(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) {
		return errors.Join(fmt.Errorf("lineage retirement approval or custody is stale"), err)
	}
	return nil
}
func lineageRetainedGuard(root string, expected LineageRetirementSnapshot, uid, gid uint32, guard func() error) func() error {
	return func() error {
		if err := guard(); err != nil {
			return err
		}
		observed, err := lineageInspect(root, uid, gid)
		if err != nil {
			return err
		}
		current := observed.snapshot
		if current.GraphSHA256 != expected.GraphSHA256 || current.Generation != expected.Generation || current.Source != expected.Source || current.Target != expected.Target || current.ServiceManager != expected.ServiceManager || !reflect.DeepEqual(current.CompletedCapsules, expected.CompletedCapsules) {
			return fmt.Errorf("retained lineage graph changed during archival")
		}
		for _, bound := range expected.Directories {
			if !bound.Present {
				continue
			}
			actual, err := lineageDirectory(root, bound.Path, uid, gid)
			if err != nil || !lineageSameDirectory(actual, bound) {
				return errors.Join(fmt.Errorf("retained lineage directory changed during archival"), err)
			}
		}
		return nil
	}
}

func lineageRevalidatePinned(root, path string, directory *pinnedDirectory, uid, gid uint32) error {
	named, err := lineageDirectory(root, path, uid, gid)
	if err != nil || !named.Present {
		return errors.Join(fmt.Errorf("lineage directory path disappeared"), err)
	}
	info, err := directory.file.Stat()
	if err != nil {
		return err
	}
	stat, err := statIdentity(info)
	if err != nil {
		return err
	}
	uuid, err := CaptureFilesystemUUID(directory.file)
	if err != nil {
		return err
	}
	held := LineageRetirementDirectory{Path: path, Present: true, Mode: uint32(info.Mode().Perm()), UID: stat.Uid, GID: stat.Gid, Device: uint64(stat.Dev), Inode: stat.Ino, FilesystemUUID: uuid}
	if !lineageSameDirectory(held, named) {
		return fmt.Errorf("lineage directory descriptor no longer names the retained path")
	}
	return nil
}

func lineageSyncSnapshot(root string, s LineageRetirementSnapshot, uid, gid uint32, guard func() error) error {
	// Synchronizing already retained files changes no namespace or runtime.
	// Bracket this read-only batch with complete native custody observations,
	// while preserving exact graph and descriptor checks at every fsync. Each
	// later publication or rename still requires its own full native guards.
	if err := lineageCheck(root, s, uid, gid, guard); err != nil {
		return err
	}
	check := func() error { return lineageCheckFiles(root, s, uid, gid) }
	paths := []string{}
	for _, record := range s.Records {
		path := record.Original.Path
		if record.Archived {
			path = record.ArchivePath
		}
		paths = append(paths, path)
	}
	if s.Intent != nil {
		paths = append(paths, s.Intent.Path)
	}
	if s.Completion != nil {
		paths = append(paths, s.Completion.Path)
	}
	main := lineageCapsule("/etc/wireguard", s.Generation, s.GraphSHA256)
	for _, path := range []string{lineagePreparedPath, filepath.Join(main, "prepared.json")} {
		present, err := inventoryLogicalExists(root, path)
		if err != nil {
			return err
		}
		if present {
			paths = append(paths, path)
		}
	}
	for _, path := range paths {
		if err := check(); err != nil {
			return err
		}
		directory, err := openPinnedDirectory(root, filepath.Dir(path), uid, gid)
		if err != nil {
			return err
		}
		exact, _, err := captureAt(directory, filepath.Base(path), path, uid, gid, maximumOwnedArtifactBytes)
		if err != nil {
			return errors.Join(err, directory.file.Close())
		}
		fd, err := unix.Openat(int(directory.file.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return errors.Join(err, directory.file.Close())
		}
		file := os.NewFile(uintptr(fd), path)
		info, statErr := file.Stat()
		if statErr != nil {
			return errors.Join(statErr, file.Close(), directory.file.Close())
		}
		st, statErr := validateOwnedFileInfo(path, info, uid, gid)
		if statErr != nil || uint64(st.Dev) != exact.Device || st.Ino != exact.Inode {
			return errors.Join(fmt.Errorf("lineage synchronization descriptor changed"), statErr, file.Close(), directory.file.Close())
		}
		err = errors.Join(check(), lineageRevalidatePinned(root, filepath.Dir(path), directory, uid, gid), lineageRetirementFault("before-file-sync:"+path))
		if err == nil {
			err = lineageRetirementSync(file)
		}
		err = errors.Join(err, file.Close(), directory.file.Close())
		if err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
	}
	for _, record := range s.Directories {
		if !record.Present {
			continue
		}
		if err := check(); err != nil {
			return err
		}
		directory, err := openPinnedDirectory(root, record.Path, uid, gid)
		if err != nil {
			return err
		}
		err = errors.Join(lineageRevalidatePinned(root, record.Path, directory, uid, gid), lineageRetirementFault("before-directory-sync:"+record.Path))
		if err == nil {
			err = lineageRetirementSync(directory.file)
		}
		err = errors.Join(err, directory.file.Close())
		if err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
	}
	return lineageCheck(root, s, uid, gid, guard)
}
func lineagePublish(root, path string, value any, uid, gid uint32, guard func() error) error {
	wire, err := policyCanonical(value)
	if err != nil {
		return err
	}
	if len(wire) > maximumOwnedArtifactBytes {
		return fmt.Errorf("lineage record exceeds its bound")
	}
	if err := guard(); err != nil {
		return err
	}
	directory, err := openPinnedDirectory(root, filepath.Dir(path), uid, gid)
	if err != nil {
		return err
	}
	defer directory.file.Close()
	fd, err := unix.Openat(int(directory.file.Fd()), ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	if err := file.Chown(int(uid), int(gid)); err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		return err
	}
	if _, err := file.Write(wire); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if err := lineageRetirementFault("before-publish-sync:" + path); err != nil {
		return err
	}
	if err := lineageRetirementSync(file); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if err := lineageRevalidatePinned(root, filepath.Dir(path), directory, uid, gid); err != nil {
		return err
	}
	if err := unix.Linkat(int(file.Fd()), "", int(directory.file.Fd()), filepath.Base(path), unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	if err := lineageRetirementFault("published:" + path); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if err := lineageRetirementSync(directory.file); err != nil {
		return err
	}
	_, actual, err := captureAt(directory, filepath.Base(path), path, uid, gid, maximumOwnedArtifactBytes)
	if err != nil || !bytes.Equal(actual, wire) {
		return errors.Join(fmt.Errorf("published lineage record changed"), err)
	}
	if err := guard(); err != nil {
		return err
	}
	return lineageRetirementFault("durable:" + path)
}
func lineageCreateDirectory(root, path string, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	parent, err := openPinnedDirectory(root, filepath.Dir(path), uid, gid)
	if err != nil {
		return err
	}
	defer parent.file.Close()
	if err := lineageRevalidatePinned(root, filepath.Dir(path), parent, uid, gid); err != nil {
		return err
	}
	if err := unix.Mkdirat(int(parent.file.Fd()), filepath.Base(path), 0700); err != nil {
		return err
	}
	if err := lineageRetirementFault("directory-created:" + path); err != nil {
		return err
	}
	directory, err := openPinnedDirectory(root, path, uid, gid)
	if err != nil {
		return err
	}
	defer directory.file.Close()
	created, err := lineageDirectory(root, path, uid, gid)
	if err != nil {
		return err
	}
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		if err := lineageRevalidatePinned(root, path, directory, uid, gid); err != nil {
			return err
		}
		if err := lineageRevalidatePinned(root, filepath.Dir(path), parent, uid, gid); err != nil {
			return err
		}
		actual, err := lineageDirectory(root, path, uid, gid)
		if err != nil || !lineageSameDirectory(actual, created) {
			return errors.Join(fmt.Errorf("new lineage directory changed"), err)
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	if err := lineageRetirementSync(directory.file); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := lineageRetirementSync(parent.file); err != nil {
		return err
	}
	return lineageRetirementFault("directory-durable:" + path)
}
func lineageMove(root string, source Artifact, destination string, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	from, err := openPinnedDirectory(root, filepath.Dir(source.Path), uid, gid)
	if err != nil {
		return err
	}
	defer from.file.Close()
	to, err := openPinnedDirectory(root, filepath.Dir(destination), uid, gid)
	if err != nil {
		return err
	}
	defer to.file.Close()
	fromInfo, err := from.file.Stat()
	if err != nil {
		return err
	}
	toInfo, err := to.file.Stat()
	if err != nil {
		return err
	}
	fromStat, err := statIdentity(fromInfo)
	if err != nil {
		return err
	}
	toStat, err := statIdentity(toInfo)
	if err != nil {
		return err
	}
	if fromStat.Dev != toStat.Dev {
		return fmt.Errorf("lineage relocation cannot cross filesystems")
	}
	actual, _, err := captureAt(from, filepath.Base(source.Path), source.Path, uid, gid, maximumOwnedArtifactBytes)
	if err != nil || !sameArtifact(actual, source) {
		return errors.Join(fmt.Errorf("lineage rename source changed"), err)
	}
	if present, err := entryExistsAt(to, filepath.Base(destination), destination); err != nil || present {
		return errors.Join(fmt.Errorf("lineage rename destination is occupied"), err)
	}
	if err := guard(); err != nil {
		return err
	}
	if err := lineageRetirementFault("before-rename:" + source.Path); err != nil {
		return err
	}
	if err := lineageRevalidatePinned(root, filepath.Dir(source.Path), from, uid, gid); err != nil {
		return err
	}
	if err := lineageRevalidatePinned(root, filepath.Dir(destination), to, uid, gid); err != nil {
		return err
	}
	if err := unix.Renameat2(int(from.file.Fd()), filepath.Base(source.Path), int(to.file.Fd()), filepath.Base(destination), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := lineageRetirementFault("renamed:" + source.Path); err != nil {
		return err
	}
	for _, directory := range []*pinnedDirectory{to, from} {
		if err := guard(); err != nil {
			return err
		}
		if err := lineageRetirementSync(directory.file); err != nil {
			return err
		}
	}
	actual, _, err = captureAt(to, filepath.Base(destination), destination, uid, gid, maximumOwnedArtifactBytes)
	if err != nil || !sameArtifact(actual, policyArtifactAt(source, destination)) {
		return errors.Join(fmt.Errorf("archived lineage identity changed"), err)
	}
	if err := guard(); err != nil {
		return err
	}
	return lineageRetirementFault("rename-durable:" + source.Path)
}

// BeginLineageRetirementGuarded publishes only the reviewed immutable graph.
// It performs no service, reload, package-manager or runtime operation.
func BeginLineageRetirementGuarded(root string, expected LineageRetirementSnapshot, approval string, uid, gid uint32, guard func() error) (LineageRetirementSnapshot, error) {
	if err := lineageCheck(root, expected, uid, gid, guard); err != nil {
		return LineageRetirementSnapshot{}, err
	}
	if expected.State != "ready" || !wireGuardOwnershipTokenPattern.MatchString(approval) {
		return LineageRetirementSnapshot{}, fmt.Errorf("lineage retirement requires an exact ready review and approval")
	}
	current, err := lineageInspect(root, uid, gid)
	if err != nil {
		return current.snapshot, err
	}
	current.intent.ApprovalSHA256 = approval
	// The snapshot is checked again immediately before publication. The caller
	// guard retains native runtime absence throughout the durable write.
	if err := lineageCheck(root, expected, uid, gid, guard); err != nil {
		return current.snapshot, err
	}
	err = lineagePublish(root, LineageRetirementIntentPath, current.intent, uid, gid, lineageRetainedGuard(root, expected, uid, gid, guard))
	observed, observeErr := InspectLineageRetirement(root, uid, gid)
	return observed, errors.Join(err, observeErr)
}

// ContinueLineageRetirementGuarded performs at most one immutable publication
// or rename. A caller may retain one approved host guard across bounded phases;
// a new invocation must first review the exact newly observed snapshot.
func ContinueLineageRetirementGuarded(root string, expected LineageRetirementSnapshot, uid, gid uint32, guard func() error) (LineageRetirementSnapshot, error) {
	if err := lineageCheck(root, expected, uid, gid, guard); err != nil {
		return LineageRetirementSnapshot{}, err
	}
	if expected.State != "pending" && expected.State != "complete" {
		return expected, fmt.Errorf("lineage retirement has no reviewed continuation")
	}
	if err := lineageSyncSnapshot(root, expected, uid, gid, guard); err != nil {
		return expected, err
	}
	if expected.State == "complete" {
		return InspectLineageRetirement(root, uid, gid)
	}
	state, err := lineageInspect(root, uid, gid)
	if err != nil {
		return state.snapshot, err
	}
	if err := lineageCheck(root, expected, uid, gid, guard); err != nil {
		return state.snapshot, err
	}
	guard = lineageRetainedGuard(root, expected, uid, gid, guard)
	apply := func() error {
		for _, directory := range state.snapshot.Directories {
			if !directory.Present {
				return lineageCreateDirectory(root, directory.Path, uid, gid, guard)
			}
		}
		if state.prepared == nil {
			prepared := lineagePrepared{Schema: lineageSchema + "-prepared", Intent: policyArtifactAt(*state.snapshot.Intent, LineageRetirementIntentPath), Directories: state.snapshot.Directories}
			return lineagePublish(root, lineagePreparedPath, prepared, uid, gid, guard)
		}
		for _, record := range state.snapshot.Records {
			if !record.Archived {
				return lineageMove(root, record.Original, record.ArchivePath, uid, gid, guard)
			}
		}
		main := lineageMain(state.intent)
		if state.preparedArtifact.Path == lineagePreparedPath {
			return lineageMove(root, *state.preparedArtifact, filepath.Join(main, "prepared.json"), uid, gid, guard)
		}
		if state.snapshot.Intent.Path == LineageRetirementIntentPath {
			return lineageMove(root, *state.snapshot.Intent, filepath.Join(main, "intent.json"), uid, gid, guard)
		}
		complete := lineageCompletion{Schema: lineageSchema + "-complete", GraphSHA256: state.intent.GraphSHA256, Intent: *state.snapshot.Intent, Prepared: *state.preparedArtifact}
		return lineagePublish(root, filepath.Join(main, "complete.json"), complete, uid, gid, guard)
	}
	err = apply()
	observed, observeErr := InspectLineageRetirement(root, uid, gid)
	return observed, errors.Join(err, observeErr)
}
