//go:build linux

package wireguardstate

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
)

const (
	SystemdPolicyFencePath           = "/etc/systemd/system/wg-quick@wg-syswarden.service"
	SystemdPolicyFenceIntentPath     = "/etc/systemd/system/.syswarden-wg-policy-fence-v1.intent"
	SystemdPolicyFenceStagePath      = "/etc/systemd/system/.syswarden-wg-policy-fence-v1.stage"
	SystemdPolicyFencePreparedPath   = "/etc/systemd/system/.syswarden-wg-policy-fence-v1.prepared"
	SystemdPolicyFenceReceiptPath    = "/etc/systemd/system/.syswarden-wg-policy-fence-v1.receipt"
	SystemdPolicyFenceArchivePath    = "/etc/systemd/system/.syswarden-wg-policy-fence-v1.retained"
	systemdPolicyFenceIntentSchema   = "syswarden-systemd-wg-policy-fence-intent-v1"
	systemdPolicyFencePreparedSchema = "syswarden-systemd-wg-policy-fence-prepared-v1"
)

// An exact empty instance unit is a native systemd mask. The caller must
// separately reload and attest the manager before claiming start exclusion.
// See https://www.freedesktop.org/software/systemd/man/257/systemd.unit.html.
const SystemdPolicyFenceContent = ""

var systemdPolicyFenceFault = func(string) error { return nil }

type systemdPolicyFenceIntent struct {
	Schema             string   `json:"schema"`
	ApprovalSHA256     string   `json:"approval_sha256"`
	SourceManifest     Artifact `json:"source_manifest"`
	TargetServerSHA256 string   `json:"target_server_sha256"`
}

type systemdPolicyFencePrepared struct {
	Schema string   `json:"schema"`
	Intent Artifact `json:"intent"`
	Fence  Artifact `json:"fence"`
}

// SystemdPolicyFenceSnapshot describes filesystem publication, not service or
// runtime acceptance. Exact manager state, absence of queued/running jobs,
// configuration custody and acknowledged reload are separate requirements.
// This file publication engine alone cannot establish service exclusion.
type SystemdPolicyFenceSnapshot struct {
	State          string    `json:"state"`
	Published      bool      `json:"published"`
	Retired        bool      `json:"retired"`
	ApprovalSHA256 string    `json:"approval_sha256,omitempty"`
	Intent         *Artifact `json:"intent,omitempty"`
	Prepared       *Artifact `json:"prepared,omitempty"`
	Receipt        *Artifact `json:"receipt,omitempty"`
	Stage          *Artifact `json:"stage,omitempty"`
	Fence          *Artifact `json:"fence,omitempty"`
	Retained       *Artifact `json:"retained,omitempty"`
	intent         systemdPolicyFenceIntent
	prepared       systemdPolicyFencePrepared
}

func InspectSystemdPolicyFence(root string, uid, gid uint32) (SystemdPolicyFenceSnapshot, error) {
	first, err := inspectSystemdPolicyFence(root, uid, gid)
	if err != nil {
		return first, err
	}
	second, err := inspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(first, second) {
		return SystemdPolicyFenceSnapshot{}, errors.Join(errors.New("Systemd policy fence changed during observation"), err)
	}
	return second, nil
}

func inspectSystemdPolicyFence(root string, uid, gid uint32) (SystemdPolicyFenceSnapshot, error) {
	var s SystemdPolicyFenceSnapshot
	records := []**Artifact{&s.Intent, &s.Prepared, &s.Receipt, &s.Stage, &s.Fence, &s.Retained}
	paths := []string{SystemdPolicyFenceIntentPath, SystemdPolicyFencePreparedPath, SystemdPolicyFenceReceiptPath,
		SystemdPolicyFenceStagePath, SystemdPolicyFencePath, SystemdPolicyFenceArchivePath}
	contents := make([][]byte, len(paths))
	for index, name := range paths {
		record, content, err := captureMigrationOptional(root, name, uid, gid)
		if err != nil {
			return s, err
		}
		*records[index], contents[index] = record, content
	}
	if s.Intent == nil {
		for _, record := range records[1:] {
			if *record != nil {
				return s, errors.New("unowned or orphaned Systemd policy fence entry must be preserved")
			}
		}
		s.State = "absent"
		return s, nil
	}
	if err := policyDecode(contents[0], &s.intent); err != nil {
		return s, err
	}
	if s.intent.Schema != systemdPolicyFenceIntentSchema || !wireGuardOwnershipTokenPattern.MatchString(s.intent.ApprovalSHA256) ||
		!wireGuardOwnershipTokenPattern.MatchString(s.intent.TargetServerSHA256) ||
		!validPlannedOrExactArtifact(s.intent.SourceManifest, ManifestPath, uid, gid) || s.intent.SourceManifest.Inode == 0 {
		return s, errors.New("invalid Systemd policy fence intent")
	}
	s.ApprovalSHA256 = s.intent.ApprovalSHA256
	if s.Prepared != nil && s.Receipt != nil {
		return s, errors.New("duplicate Systemd policy fence commitment")
	}
	preparedWire := contents[1]
	if s.Receipt != nil {
		preparedWire = contents[2]
	}
	if s.Prepared != nil || s.Receipt != nil {
		if err := policyDecode(preparedWire, &s.prepared); err != nil {
			return s, err
		}
		if s.prepared.Schema != systemdPolicyFencePreparedSchema || !sameArtifact(s.prepared.Intent, *s.Intent) ||
			!validPlannedOrExactArtifact(s.prepared.Fence, SystemdPolicyFencePath, uid, gid) || s.prepared.Fence.Inode == 0 ||
			s.prepared.Fence.SHA256 != plannedArtifact(SystemdPolicyFencePath, []byte(SystemdPolicyFenceContent), uid, gid).SHA256 {
			return s, errors.New("Systemd policy fence commitment does not bind its exact intent and inode")
		}
	}
	present := 0
	for index, record := range []*Artifact{s.Stage, s.Fence, s.Retained} {
		if record == nil {
			continue
		}
		present++
		if !bytes.Equal(contents[index+3], []byte(SystemdPolicyFenceContent)) {
			return s, errors.New("Systemd policy fence content changed")
		}
		if s.Prepared != nil || s.Receipt != nil {
			if !policySameAt(record, s.prepared.Fence) {
				return s, errors.New("Systemd policy fence inode changed")
			}
		}
	}
	if present > 1 {
		return s, errors.New("Systemd policy fence has conflicting locations")
	}
	switch {
	case s.Receipt != nil:
		if s.Retained == nil {
			return s, errors.New("retired Systemd fence lacks its exact retained artifact")
		}
		s.State, s.Retired = "retired", true
	case s.Prepared != nil:
		switch {
		case s.Stage != nil:
			s.State = "prepared"
		case s.Fence != nil:
			s.State, s.Published = "published", true
		case s.Retained != nil:
			s.State = "retaining"
		default:
			return s, errors.New("committed Systemd fence inode is missing")
		}
	case s.Fence != nil || s.Retained != nil:
		return s, errors.New("Systemd policy fence appeared without a durable inode commitment")
	case s.Stage != nil:
		s.State = "staged"
	default:
		s.State = "intent"
	}
	return s, nil
}

// BeginSystemdPolicyFence records exact source/approval intent before staging.
// The caller must hold the WireGuard mutation guard and bind exact reviewed
// manager inputs. Publishing this file does not acknowledge a manager reload.
func BeginSystemdPolicyFence(root string, expected OwnedPolicySnapshot, approval string, uid, gid uint32) error {
	return beginSystemdPolicyFence(root, expected, approval, uid, gid, func() error { return nil })
}

// BeginSystemdPolicyFenceGuarded revalidates the caller's retained lifecycle and service
// exclusion before and after each durable publication step. A missing guard
// never grants authority. The unguarded entry point remains a file-only engine.
func BeginSystemdPolicyFenceGuarded(root string, expected OwnedPolicySnapshot, approval string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("WireGuard publication requires a live host exclusion guard")
	}
	return beginSystemdPolicyFence(root, expected, approval, uid, gid, guard)
}

func beginSystemdPolicyFence(root string, expected OwnedPolicySnapshot, approval string, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	if !wireGuardOwnershipTokenPattern.MatchString(approval) {
		return errors.New("invalid Systemd fence approval digest")
	}
	current, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) || current.Source.PolicyVersion != 0 || current.Manifest.OpenRCServiceLink != nil {
		return errors.Join(errors.New("Systemd fence requires the exact owned v1 policy without an OpenRC service link"), err)
	}
	state, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || state.State != "absent" {
		return errors.Join(errors.New("Systemd policy fence state already exists"), err)
	}
	intent := systemdPolicyFenceIntent{Schema: systemdPolicyFenceIntentSchema, ApprovalSHA256: approval,
		SourceManifest: current.ManifestArtifact, TargetServerSHA256: current.TargetServerSHA256}
	if err := guard(); err != nil {
		return err
	}
	if err := writeSystemdFenceValue(root, SystemdPolicyFenceIntentPath, intent, uid, gid); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	return systemdPolicyFenceFault("intent")
}

func writeSystemdFenceValue(root, name string, value any, uid, gid uint32) error {
	wire, err := policyCanonical(value)
	if err != nil {
		return err
	}
	return writeLegacyMigrationFile(root, name, wire, uid, gid)
}

// ContinueSystemdPolicyFence publishes only the fixed guard. An exact persistent
// record binds its inode before the service-visible atomic rename. A retry must
// be separately authorized from a new read-only snapshot after any interruption.
func ContinueSystemdPolicyFence(root string, expected SystemdPolicyFenceSnapshot, uid, gid uint32) error {
	return continueSystemdPolicyFence(root, expected, uid, gid, func() error { return nil })
}

// ContinueSystemdPolicyFenceGuarded revalidates the caller's retained lifecycle and service
// exclusion before and after each durable publication step. A missing guard
// never grants authority. The unguarded entry point remains a file-only engine.
func ContinueSystemdPolicyFenceGuarded(root string, expected SystemdPolicyFenceSnapshot, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("WireGuard publication requires a live host exclusion guard")
	}
	return continueSystemdPolicyFence(root, expected, uid, gid, guard)
}

func continueSystemdPolicyFence(root string, expected SystemdPolicyFenceSnapshot, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	current, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) {
		return errors.Join(errors.New("Systemd fence changed before continuation"), err)
	}
	if current.Published {
		return nil
	}
	if current.Retired || current.State == "absent" || current.State == "retaining" {
		return errors.New("Systemd fence is not publishable")
	}
	for steps := 0; steps < 3; steps++ {
		current, err = InspectSystemdPolicyFence(root, uid, gid)
		if err != nil {
			return err
		}
		if current.Intent == nil || expected.Intent == nil || !sameArtifact(*current.Intent, *expected.Intent) {
			return errors.New("Systemd policy fence immutable intent changed during the operation")
		}
		policy, err := InspectOwnedPolicy(root, uid, gid)
		if err != nil || !sameArtifact(policy.ManifestArtifact, current.intent.SourceManifest) || policy.Source.PolicyVersion != 0 || policy.TargetServerSHA256 != current.intent.TargetServerSHA256 {
			return errors.Join(errors.New("owned WireGuard policy changed before fence publication"), err)
		}
		if err := guard(); err != nil {
			return err
		}
		var point string
		switch current.State {
		case "published":
			return nil
		case "intent":
			err = writeLegacyMigrationFile(root, SystemdPolicyFenceStagePath, []byte(SystemdPolicyFenceContent), uid, gid)
			point = "stage"
		case "staged":
			bound := policyArtifactAt(*current.Stage, SystemdPolicyFencePath)
			err = writeSystemdFenceValue(root, SystemdPolicyFencePreparedPath,
				systemdPolicyFencePrepared{Schema: systemdPolicyFencePreparedSchema, Intent: *current.Intent, Fence: bound}, uid, gid)
			point = "prepared"
		case "prepared":
			err = renameLegacyMigrationFile(root, *current.Stage, SystemdPolicyFencePath, nil, uid, gid)
			point = "published"
		default:
			return fmt.Errorf("Systemd fence cannot continue state %q", current.State)
		}
		if err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := systemdPolicyFenceFault(point); err != nil {
			return err
		}
	}
	final, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !final.Published {
		return errors.Join(errors.New("Systemd fence publication did not converge"), err)
	}
	return guard()
}

// RetireSystemdPolicyFence moves the exact guard into a private inert archive
// only after the bound v2 file pair is committed. The caller still holds the
// host mutation guard. Its caller must separately attest the manager reload
// after retirement; no start or runtime acceptance is authorized here.
func RetireSystemdPolicyFence(root string, expected SystemdPolicyFenceSnapshot, transition PolicyTransitionSnapshot, uid, gid uint32) error {
	return retireSystemdPolicyFence(root, expected, transition, uid, gid, func() error { return nil })
}

// RetireSystemdPolicyFenceGuarded revalidates the caller's retained lifecycle and service
// exclusion before and after each durable publication step. A missing guard
// never grants authority. The unguarded entry point remains a file-only engine.
func RetireSystemdPolicyFenceGuarded(root string, expected SystemdPolicyFenceSnapshot, transition PolicyTransitionSnapshot, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("WireGuard publication requires a live host exclusion guard")
	}
	return retireSystemdPolicyFence(root, expected, transition, uid, gid, guard)
}

func retireSystemdPolicyFence(root string, expected SystemdPolicyFenceSnapshot, transition PolicyTransitionSnapshot, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	current, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) {
		return errors.Join(errors.New("Systemd fence changed before retirement"), err)
	}
	for steps := 0; steps < 2; steps++ {
		current, err = InspectSystemdPolicyFence(root, uid, gid)
		if err != nil {
			return err
		}
		if current.Intent == nil || expected.Intent == nil || !sameArtifact(*current.Intent, *expected.Intent) {
			return errors.New("Systemd policy fence immutable intent changed during the operation")
		}
		policy, err := InspectPolicyTransition(root, uid, gid)
		if err != nil || !reflect.DeepEqual(policy, transition) || !policy.FilesCommitted || policy.Complete ||
			!sameArtifact(policy.intent.ManifestArtifact, current.intent.SourceManifest) || policy.intent.TargetSHA256 != current.intent.TargetServerSHA256 {
			return errors.Join(errors.New("Systemd fence retirement requires its exact committed scoped successor"), err)
		}
		if err := guard(); err != nil {
			return err
		}
		var point string
		switch current.State {
		case "published":
			err = renameLegacyMigrationFile(root, *current.Fence, SystemdPolicyFenceArchivePath, nil, uid, gid)
			point = "retained"
		case "retaining":
			err = renameLegacyMigrationFile(root, *current.Prepared, SystemdPolicyFenceReceiptPath, nil, uid, gid)
			point = "receipt"
		case "retired":
			return nil
		default:
			return errors.New("Systemd fence is not ready for retirement")
		}
		if err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := systemdPolicyFenceFault(point); err != nil {
			return err
		}
	}
	final, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !final.Retired {
		return errors.Join(errors.New("Systemd fence retirement did not converge"), err)
	}
	return guard()
}

// A product fence intent blocks all ordinary lifecycle paths even before the
// service-visible guard is published. An unrelated administrator configuration
// alone is never interpreted as a product transaction or ownership claim.
func refusePendingSystemdPolicyFence(root string) error {
	present := false
	for _, name := range []string{SystemdPolicyFenceIntentPath, SystemdPolicyFenceStagePath,
		SystemdPolicyFencePreparedPath, SystemdPolicyFenceReceiptPath, SystemdPolicyFenceArchivePath} {
		exists, err := inventoryLogicalExists(root, name)
		if err != nil {
			return err
		}
		present = present || exists
	}
	if !present {
		return nil
	}
	directory, err := openPinnedInventoryDirectory(root, "/etc/systemd/system")
	if err != nil {
		return err
	}
	info, statErr := directory.file.Stat()
	closeErr := directory.file.Close()
	if err := errors.Join(statErr, closeErr); err != nil {
		return err
	}
	owner, err := statIdentity(info)
	if err != nil {
		return err
	}
	fence, err := InspectSystemdPolicyFence(root, owner.Uid, owner.Gid)
	if err != nil || !fence.Retired {
		return errors.Join(errors.New("Systemd WireGuard policy fence requires explicit recovery; preserve its records"), err)
	}
	lineage, err := inspectPolicyTransition(root, owner.Uid, owner.Gid, true)
	if err != nil || !lineage.Complete || lineage.State != "lineage" ||
		!sameArtifact(lineage.intent.ManifestArtifact, fence.intent.SourceManifest) ||
		lineage.intent.TargetSHA256 != fence.intent.TargetServerSHA256 {
		return errors.Join(errors.New("retired Systemd WireGuard fence lacks its exact completed policy lineage"), err)
	}
	return nil
}

// BindsOwnedPolicy checks the original reviewed source without requiring its
// live file names to remain unchanged during the separate publication journal.
func (snapshot SystemdPolicyFenceSnapshot) BindsOwnedPolicy(source OwnedPolicySnapshot, approval string) bool {
	return snapshot.Intent != nil && snapshot.intent.ApprovalSHA256 == approval &&
		sameArtifact(snapshot.intent.SourceManifest, source.ManifestArtifact) &&
		snapshot.intent.TargetServerSHA256 == source.TargetServerSHA256 && source.Source.PolicyVersion == 0
}
