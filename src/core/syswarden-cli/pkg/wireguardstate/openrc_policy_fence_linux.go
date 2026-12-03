//go:build linux

package wireguardstate

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
)

const (
	OpenRCPolicyFencePath           = "/etc/conf.d/wg-quick.wg-syswarden"
	OpenRCPolicyFenceIntentPath     = "/etc/conf.d/.syswarden-wg-policy-fence-v1.intent"
	OpenRCPolicyFenceStagePath      = "/etc/conf.d/.syswarden-wg-policy-fence-v1.stage"
	OpenRCPolicyFencePreparedPath   = "/etc/conf.d/.syswarden-wg-policy-fence-v1.prepared"
	OpenRCPolicyFenceReceiptPath    = "/etc/conf.d/.syswarden-wg-policy-fence-v1.receipt"
	OpenRCPolicyFenceArchivePath    = "/etc/conf.d/.syswarden-wg-policy-fence-v1.retained"
	openRCPolicyFenceIntentSchema   = "syswarden-openrc-wg-policy-fence-intent-v1"
	openRCPolicyFencePreparedSchema = "syswarden-openrc-wg-policy-fence-prepared-v1"
)

// OpenRCPolicyFenceContent is loaded only for the exact qualified service.
// Provider and configuration custody are a separate caller prerequisite.
const OpenRCPolicyFenceContent = "# SysWarden-owned WireGuard policy transition fence.\nstart_pre() {\n eerror 'SysWarden WireGuard policy transition requires explicit recovery.'\n return 1\n}\n"

var openRCPolicyFenceFault = func(string) error { return nil }

type openRCPolicyFenceIntent struct {
	Schema             string   `json:"schema"`
	ApprovalSHA256     string   `json:"approval_sha256"`
	SourceManifest     Artifact `json:"source_manifest"`
	TargetServerSHA256 string   `json:"target_server_sha256"`
}

type openRCPolicyFencePrepared struct {
	Schema string   `json:"schema"`
	Intent Artifact `json:"intent"`
	Fence  Artifact `json:"fence"`
}

// OpenRCPolicyFenceSnapshot describes filesystem publication, not service or
// runtime acceptance. A live native mutex and manager-input custody are still
// required before every transition. The inactive migration coordinator supplies
// those guards independently of this file publication engine.
type OpenRCPolicyFenceSnapshot struct {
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
	intent         openRCPolicyFenceIntent
	prepared       openRCPolicyFencePrepared
}

func InspectOpenRCPolicyFence(root string, uid, gid uint32) (OpenRCPolicyFenceSnapshot, error) {
	first, err := inspectOpenRCPolicyFence(root, uid, gid)
	if err != nil {
		return first, err
	}
	second, err := inspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(first, second) {
		return OpenRCPolicyFenceSnapshot{}, errors.Join(errors.New("OpenRC policy fence changed during observation"), err)
	}
	return second, nil
}

func inspectOpenRCPolicyFence(root string, uid, gid uint32) (OpenRCPolicyFenceSnapshot, error) {
	var s OpenRCPolicyFenceSnapshot
	records := []**Artifact{&s.Intent, &s.Prepared, &s.Receipt, &s.Stage, &s.Fence, &s.Retained}
	paths := []string{OpenRCPolicyFenceIntentPath, OpenRCPolicyFencePreparedPath, OpenRCPolicyFenceReceiptPath,
		OpenRCPolicyFenceStagePath, OpenRCPolicyFencePath, OpenRCPolicyFenceArchivePath}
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
				return s, errors.New("unowned or orphaned OpenRC policy fence entry must be preserved")
			}
		}
		s.State = "absent"
		return s, nil
	}
	if err := policyDecode(contents[0], &s.intent); err != nil {
		return s, err
	}
	if s.intent.Schema != openRCPolicyFenceIntentSchema || !wireGuardOwnershipTokenPattern.MatchString(s.intent.ApprovalSHA256) ||
		!wireGuardOwnershipTokenPattern.MatchString(s.intent.TargetServerSHA256) ||
		!validPlannedOrExactArtifact(s.intent.SourceManifest, ManifestPath, uid, gid) || s.intent.SourceManifest.Inode == 0 {
		return s, errors.New("invalid OpenRC policy fence intent")
	}
	s.ApprovalSHA256 = s.intent.ApprovalSHA256
	if s.Prepared != nil && s.Receipt != nil {
		return s, errors.New("duplicate OpenRC policy fence commitment")
	}
	preparedWire := contents[1]
	if s.Receipt != nil {
		preparedWire = contents[2]
	}
	if s.Prepared != nil || s.Receipt != nil {
		if err := policyDecode(preparedWire, &s.prepared); err != nil {
			return s, err
		}
		if s.prepared.Schema != openRCPolicyFencePreparedSchema || !sameArtifact(s.prepared.Intent, *s.Intent) ||
			!validPlannedOrExactArtifact(s.prepared.Fence, OpenRCPolicyFencePath, uid, gid) || s.prepared.Fence.Inode == 0 ||
			s.prepared.Fence.SHA256 != plannedArtifact(OpenRCPolicyFencePath, []byte(OpenRCPolicyFenceContent), uid, gid).SHA256 {
			return s, errors.New("OpenRC policy fence commitment does not bind its exact intent and inode")
		}
	}
	present := 0
	for index, record := range []*Artifact{s.Stage, s.Fence, s.Retained} {
		if record == nil {
			continue
		}
		present++
		if !bytes.Equal(contents[index+3], []byte(OpenRCPolicyFenceContent)) {
			return s, errors.New("OpenRC policy fence content changed")
		}
		if s.Prepared != nil || s.Receipt != nil {
			if !policySameAt(record, s.prepared.Fence) {
				return s, errors.New("OpenRC policy fence inode changed")
			}
		}
	}
	if present > 1 {
		return s, errors.New("OpenRC policy fence has conflicting locations")
	}
	switch {
	case s.Receipt != nil:
		if s.Retained == nil {
			return s, errors.New("retired OpenRC fence lacks its exact retained artifact")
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
			return s, errors.New("committed OpenRC fence inode is missing")
		}
	case s.Fence != nil || s.Retained != nil:
		return s, errors.New("OpenRC policy fence appeared without a durable inode commitment")
	case s.Stage != nil:
		s.State = "staged"
	default:
		s.State = "intent"
	}
	return s, nil
}

// BeginOpenRCPolicyFence records exact source/approval intent before staging.
// The caller must already hold the real native service mutex, verified manager
// inputs, and the WireGuard mutation guard. This API does not establish them.
func BeginOpenRCPolicyFence(root string, expected OwnedPolicySnapshot, approval string, uid, gid uint32) error {
	return beginOpenRCPolicyFence(root, expected, approval, uid, gid, func() error { return nil })
}

// BeginOpenRCPolicyFenceGuarded revalidates the caller's retained lifecycle and service
// exclusion before and after each durable publication step. A missing guard
// never grants authority. The unguarded entry point remains a file-only engine.
func BeginOpenRCPolicyFenceGuarded(root string, expected OwnedPolicySnapshot, approval string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("WireGuard publication requires a live host exclusion guard")
	}
	return beginOpenRCPolicyFence(root, expected, approval, uid, gid, guard)
}

func beginOpenRCPolicyFence(root string, expected OwnedPolicySnapshot, approval string, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	if !wireGuardOwnershipTokenPattern.MatchString(approval) {
		return errors.New("invalid OpenRC fence approval digest")
	}
	current, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) || current.Source.PolicyVersion != 0 || current.Manifest.OpenRCServiceLink == nil {
		return errors.Join(errors.New("OpenRC fence requires the exact owned v1 policy and service link"), err)
	}
	state, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || state.State != "absent" {
		return errors.Join(errors.New("OpenRC policy fence state already exists"), err)
	}
	intent := openRCPolicyFenceIntent{Schema: openRCPolicyFenceIntentSchema, ApprovalSHA256: approval,
		SourceManifest: current.ManifestArtifact, TargetServerSHA256: current.TargetServerSHA256}
	if err := guard(); err != nil {
		return err
	}
	if err := writeOpenRCFenceValue(root, OpenRCPolicyFenceIntentPath, intent, uid, gid); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	return openRCPolicyFenceFault("intent")
}

func writeOpenRCFenceValue(root, name string, value any, uid, gid uint32) error {
	wire, err := policyCanonical(value)
	if err != nil {
		return err
	}
	return writeLegacyMigrationFile(root, name, wire, uid, gid)
}

// ContinueOpenRCPolicyFence publishes only the fixed guard. An exact persistent
// record binds its inode before the service-visible atomic rename. A retry must
// be separately authorized from a new read-only snapshot after any interruption.
func ContinueOpenRCPolicyFence(root string, expected OpenRCPolicyFenceSnapshot, uid, gid uint32) error {
	return continueOpenRCPolicyFence(root, expected, uid, gid, func() error { return nil })
}

// ContinueOpenRCPolicyFenceGuarded revalidates the caller's retained lifecycle and service
// exclusion before and after each durable publication step. A missing guard
// never grants authority. The unguarded entry point remains a file-only engine.
func ContinueOpenRCPolicyFenceGuarded(root string, expected OpenRCPolicyFenceSnapshot, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("WireGuard publication requires a live host exclusion guard")
	}
	return continueOpenRCPolicyFence(root, expected, uid, gid, guard)
}

func continueOpenRCPolicyFence(root string, expected OpenRCPolicyFenceSnapshot, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	current, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) {
		return errors.Join(errors.New("OpenRC fence changed before continuation"), err)
	}
	if current.Published {
		return nil
	}
	if current.Retired || current.State == "absent" || current.State == "retaining" {
		return errors.New("OpenRC fence is not publishable")
	}
	for steps := 0; steps < 3; steps++ {
		current, err = InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			return err
		}
		if current.Intent == nil || expected.Intent == nil || !sameArtifact(*current.Intent, *expected.Intent) {
			return errors.New("OpenRC policy fence immutable intent changed during the operation")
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
			err = writeLegacyMigrationFile(root, OpenRCPolicyFenceStagePath, []byte(OpenRCPolicyFenceContent), uid, gid)
			point = "stage"
		case "staged":
			bound := policyArtifactAt(*current.Stage, OpenRCPolicyFencePath)
			err = writeOpenRCFenceValue(root, OpenRCPolicyFencePreparedPath,
				openRCPolicyFencePrepared{Schema: openRCPolicyFencePreparedSchema, Intent: *current.Intent, Fence: bound}, uid, gid)
			point = "prepared"
		case "prepared":
			err = renameLegacyMigrationFile(root, *current.Stage, OpenRCPolicyFencePath, nil, uid, gid)
			point = "published"
		default:
			return fmt.Errorf("OpenRC fence cannot continue state %q", current.State)
		}
		if err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := openRCPolicyFenceFault(point); err != nil {
			return err
		}
	}
	final, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || !final.Published {
		return errors.Join(errors.New("OpenRC fence publication did not converge"), err)
	}
	return guard()
}

// RetireOpenRCPolicyFence moves the exact guard into a private inert archive
// only after the bound v2 file pair is committed. The caller still holds the
// native mutex. This does not authorize a start or attest runtime acceptance.
func RetireOpenRCPolicyFence(root string, expected OpenRCPolicyFenceSnapshot, transition PolicyTransitionSnapshot, uid, gid uint32) error {
	return retireOpenRCPolicyFence(root, expected, transition, uid, gid, func() error { return nil })
}

// RetireOpenRCPolicyFenceGuarded revalidates the caller's retained lifecycle and service
// exclusion before and after each durable publication step. A missing guard
// never grants authority. The unguarded entry point remains a file-only engine.
func RetireOpenRCPolicyFenceGuarded(root string, expected OpenRCPolicyFenceSnapshot, transition PolicyTransitionSnapshot, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("WireGuard publication requires a live host exclusion guard")
	}
	return retireOpenRCPolicyFence(root, expected, transition, uid, gid, guard)
}

func retireOpenRCPolicyFence(root string, expected OpenRCPolicyFenceSnapshot, transition PolicyTransitionSnapshot, uid, gid uint32, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	current, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(current, expected) {
		return errors.Join(errors.New("OpenRC fence changed before retirement"), err)
	}
	for steps := 0; steps < 2; steps++ {
		current, err = InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			return err
		}
		if current.Intent == nil || expected.Intent == nil || !sameArtifact(*current.Intent, *expected.Intent) {
			return errors.New("OpenRC policy fence immutable intent changed during the operation")
		}
		policy, err := InspectPolicyTransition(root, uid, gid)
		if err != nil || !reflect.DeepEqual(policy, transition) || !policy.FilesCommitted || policy.Complete ||
			!sameArtifact(policy.intent.ManifestArtifact, current.intent.SourceManifest) || policy.intent.TargetSHA256 != current.intent.TargetServerSHA256 {
			return errors.Join(errors.New("OpenRC fence retirement requires its exact committed scoped successor"), err)
		}
		if err := guard(); err != nil {
			return err
		}
		var point string
		switch current.State {
		case "published":
			err = renameLegacyMigrationFile(root, *current.Fence, OpenRCPolicyFenceArchivePath, nil, uid, gid)
			point = "retained"
		case "retaining":
			err = renameLegacyMigrationFile(root, *current.Prepared, OpenRCPolicyFenceReceiptPath, nil, uid, gid)
			point = "receipt"
		case "retired":
			return nil
		default:
			return errors.New("OpenRC fence is not ready for retirement")
		}
		if err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := openRCPolicyFenceFault(point); err != nil {
			return err
		}
	}
	final, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || !final.Retired {
		return errors.Join(errors.New("OpenRC fence retirement did not converge"), err)
	}
	return guard()
}

// A product fence intent blocks all ordinary lifecycle paths even before the
// service-visible guard is published. An unrelated administrator configuration
// alone is never interpreted as a product transaction or ownership claim.
func refusePendingOpenRCPolicyFence(root string) error {
	present := false
	for _, name := range []string{OpenRCPolicyFenceIntentPath, OpenRCPolicyFenceStagePath,
		OpenRCPolicyFencePreparedPath, OpenRCPolicyFenceReceiptPath, OpenRCPolicyFenceArchivePath} {
		exists, err := inventoryLogicalExists(root, name)
		if err != nil {
			return err
		}
		present = present || exists
	}
	if !present {
		return nil
	}
	directory, err := openPinnedInventoryDirectory(root, "/etc/conf.d")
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
	fence, err := InspectOpenRCPolicyFence(root, owner.Uid, owner.Gid)
	if err != nil || !fence.Retired {
		return errors.Join(errors.New("OpenRC WireGuard policy fence requires explicit recovery; preserve its records"), err)
	}
	lineage, err := inspectPolicyTransition(root, owner.Uid, owner.Gid, true)
	if err != nil || !lineage.Complete || lineage.State != "lineage" ||
		!sameArtifact(lineage.intent.ManifestArtifact, fence.intent.SourceManifest) ||
		lineage.intent.TargetSHA256 != fence.intent.TargetServerSHA256 {
		return errors.Join(errors.New("retired OpenRC WireGuard fence lacks its exact completed policy lineage"), err)
	}
	return nil
}

// BindsOwnedPolicy checks the original reviewed source without requiring its
// live file names to remain unchanged during the separate publication journal.
func (snapshot OpenRCPolicyFenceSnapshot) BindsOwnedPolicy(source OwnedPolicySnapshot, approval string) bool {
	return snapshot.Intent != nil && snapshot.intent.ApprovalSHA256 == approval &&
		sameArtifact(snapshot.intent.SourceManifest, source.ManifestArtifact) &&
		snapshot.intent.TargetServerSHA256 == source.TargetServerSHA256 && source.Source.PolicyVersion == 0
}
