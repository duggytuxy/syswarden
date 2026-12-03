//go:build linux

package system

import (
	"errors"
	"reflect"
	"strings"

	"syswarden-cli/config"
)

const nativeRepairExecutionSchema = "syswarden-native-repair-execution/v1"
const nativeRepairReceiptExecutionSchema = config.DEBRepairReceiptExecutionSchema
const nativeRepairHandoffSchema = "syswarden-native-repair-handoff/v1"
const nativeRepairApprovalPurpose = "explicit-exact-reinstall-preserving-existing-policy"

// These records define only exact reinstall of the authenticated closed update
// origin. They cannot enter the strictly-newer native update dispatcher.
// Repair approval and live custody remain separate from update authority.
type nativeRepairRegistration struct {
	Name         string `json:"name"`
	Selection    string `json:"selection"`
	Flag         string `json:"flag"`
	State        string `json:"state"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}

type nativeRepairExecution struct {
	Schema                       string                      `json:"schema"`
	Operation                    string                      `json:"operation"`
	PreparationSHA256            string                      `json:"preparation_sha256"`
	Source                       nativeRepairSource          `json:"source"`
	Registration                 nativeRepairRegistration    `json:"registration"`
	NativeManager                nativeActivationRuntimeFile `json:"native_manager"`
	ActivationAuthorityUnchanged bool                        `json:"activation_authority_unchanged"`
}

type nativeRepairApproval struct {
	Schema          string `json:"schema"`
	ExecutionSHA256 string `json:"execution_sha256"`
	Purpose         string `json:"purpose"`
}

type nativeRepairArmed struct {
	Schema            string                      `json:"schema"`
	ExecutionSHA256   string                      `json:"execution_sha256"`
	ApprovalSHA256    string                      `json:"approval_sha256"`
	Coordinator       apkNativeProcess            `json:"coordinator"`
	Helper            nativeActivationRuntimeFile `json:"helper"`
	Dispatcher        apkTransitionHostEntry      `json:"dispatcher"`
	Socket            apkTransitionIdentity       `json:"socket"`
	ArchiveDescriptor int                         `json:"archive_descriptor,omitempty"`
}

type nativeRepairStarted struct {
	Schema          string           `json:"schema"`
	ExecutionSHA256 string           `json:"execution_sha256"`
	Native          apkNativeProcess `json:"native"`
}

// The predecessor digest and fixed sequence make historical acknowledgment
// order independently checkable. An unordered set of positive callbacks is not
// sufficient to prove the one permitted forward transaction.
type nativeRepairAcknowledgment struct {
	Schema          string                             `json:"schema"`
	ExecutionSHA256 string                             `json:"execution_sha256"`
	ArmedSHA256     string                             `json:"armed_sha256"`
	Sequence        int                                `json:"sequence"`
	Phase           string                             `json:"phase"`
	PreviousSHA256  string                             `json:"previous_sha256"`
	Native          apkNativeProcess                   `json:"native"`
	Helper          apkNativeProcess                   `json:"helper"`
	Receipt         *config.DEBRepairGenerationReceipt `json:"installed_generation,omitempty"`
}

type nativeRepairNativeResult struct {
	Schema          string                             `json:"schema"`
	ExecutionSHA256 string                             `json:"execution_sha256"`
	Native          apkNativeProcess                   `json:"native"`
	ExitCode        int                                `json:"exit_code"`
	Completed       bool                               `json:"completed"`
	OutputSHA256    string                             `json:"output_sha256"`
	LastAckSHA256   string                             `json:"last_ack_sha256"`
	Receipt         *config.DEBRepairGenerationReceipt `json:"installed_generation,omitempty"`
}

type nativeRepairResourcesClosed struct {
	Schema           string `json:"schema"`
	ExecutionSHA256  string `json:"execution_sha256"`
	NativeExited     bool   `json:"native_exited"`
	SocketAbsent     bool   `json:"socket_absent"`
	DispatcherAbsent bool   `json:"dispatcher_absent"`
}

type nativeRepairTerminalClosed struct {
	Schema                       string            `json:"schema"`
	Operation                    string            `json:"operation"`
	ExecutionSHA256              string            `json:"execution_sha256"`
	Mode                         string            `json:"mode"`
	ActivationAuthorityUnchanged bool              `json:"activation_authority_unchanged"`
	Records                      map[string]string `json:"records"`
}

func (e *nativeRepairExecution) phases() []string {
	return nativeRepairPhases(e.Source.Origin.Artifact.Archive.debPostInvoke)
}

func nativeRepairPhases(postInvoke bool) []string {
	if postInvoke {
		return []string{"pre-remove", "pre-install", "post-install"}
	}
	return []string{"pre-remove", "pre-install", "post-remove", "post-install"}
}

func validateNativeRepairRegistration(registration nativeRepairRegistration, name, version string) error {
	if !validNativeProductPackageName(name) || registration != (nativeRepairRegistration{name, "install", "ok", "installed", strings.TrimPrefix(version, "v"), "amd64"}) {
		return errors.New("exact reinstall requires the unchanged fully installed DEB registration")
	}
	return validateQualificationCandidateVersion(version)
}

// This validates a source already authenticated with retained update-root custody.
// It does not turn caller-created records into signed origin evidence. Writers
// reauthenticate that origin and compare the complete source before publication.
func validateNativeRepairSource(source *nativeRepairSource) error {
	if source == nil || !source.validSchema() || source.Operation != nativeRepairOperation || (source.Mode != "active" && source.Mode != "inactive") || !validNativeProductPackageName(source.PackageName) || source.Format != packageFormatDEB {
		return errors.New("native repair source contract is incomplete")
	}
	origin := source.Origin
	if origin.Schema != "syswarden-native-repair-update-origin/v1" || !validSHA256(origin.UpdateExecutionSHA256) || !validSHA256(origin.UpdatePreparationSHA256) || !validSHA256(origin.TerminalClosureSHA256) || !validSHA256(origin.Artifact.ManifestSHA256) || !validSHA256(origin.Artifact.SignatureSHA256) {
		return errors.New("native repair requires exact closed signed-update provenance")
	}
	artifact := origin.Artifact
	target, err := nativeUpdateTarget(artifact.Version, packageFormatDEB, source.PackageName)
	if err != nil {
		return err
	}
	if artifact.Artifact.PackageName != source.PackageName || artifact.Artifact.OS != "linux" || artifact.Artifact.Architecture != "amd64" || artifact.Artifact.Format != packageFormatDEB || artifact.Artifact.Filename != target.filename || artifact.Artifact.Size <= 0 || artifact.Artifact.Size > maxPackageBytes || !validSHA256(artifact.Artifact.SHA256) || !validSHA256(artifact.Archive.MetadataSHA256) || !validSHA256(artifact.Archive.DependenciesSHA256) {
		return errors.New("native repair artifact identity or metadata is incomplete")
	}
	if artifact.Archive.identity != (nativePackageHeaderIdentity{source.PackageName, strings.TrimPrefix(artifact.Version, "v"), "amd64"}) {
		return errors.New("native repair original native header differs from selected registration")
	}
	names := []string{"postinst", "postrm", "preinst", "prerm"}
	if artifact.Archive.debPostInvoke {
		policy, err := nativeDEBRemovalFinishPolicy(source.Tool.Executable.SHA256)
		member, present := nativeUpdateArchiveMember(artifact.Archive, nativeRemovalAdmissionPath)
		if err != nil || policy != source.DEBRemovalPolicy || !present || member.Kind != "file" || member.Mode != 0644 || member.Target != "" || member.Size != int64(len(policy)) || member.SHA256 != apkTransitionDigest([]byte(policy)) {
			return errors.New("native repair post-invoke policy differs from its authenticated CLI")
		}
		names = []string{"postinst", "preinst", "prerm"}
	} else if source.DEBRemovalPolicy != "" {
		return errors.New("historical native repair contains a different removal profile")
	}
	if len(artifact.Archive.Scripts) != len(names) {
		return errors.New("native repair requires the exact original lifecycle script inventory")
	}
	for index, name := range names {
		script := artifact.Archive.Scripts[index]
		if script.Name != name || script.Size <= 0 || script.Size > 1<<20 || !validSHA256(script.SHA256) {
			return errors.New("native repair lifecycle script inventory is incomplete or unordered")
		}
	}
	if err := attestNativeRepairTool(artifact, source.Tool); err != nil {
		return err
	}
	if source.Tool.ParentPID <= 0 || source.Tool.ParentPID == source.Tool.PID || !nativeRepairRuntimeFile(source.Tool.Executable, 0750) {
		return errors.New("native repair original tool metadata is unsafe")
	}
	if err := attestNativeRepairObservation(source.Observation, source.Observation, source.Mode, false); err != nil {
		return err
	}
	if source.Mode == "active" {
		core, ok := nativeUpdateArchiveMember(artifact.Archive, nativeActivationCorePath)
		if !ok || core.Kind != "file" || core.Mode != 0750 || source.Observation.Core.Executable.SHA256 != core.SHA256 || source.Observation.Core.Executable.Identity.Links != 1 {
			return errors.New("native repair requires the exact original running package image")
		}
	}
	return nil
}

func validateNativeRepairExecution(execution nativeRepairExecution) error {
	if !config.ValidDEBRepairExecutionSchema(execution.Schema, execution.Source.DEBRemovalPolicy) || execution.Operation != nativeRepairOperation || !validSHA256(execution.PreparationSHA256) || !execution.ActivationAuthorityUnchanged {
		return errors.New("native repair execution contract is incomplete")
	}
	if err := validateNativeRepairSource(&execution.Source); err != nil {
		return err
	}
	if !nativeRepairRuntimeFile(execution.NativeManager, 0755) {
		return errors.New("native repair manager generation is incomplete")
	}
	return validateNativeRepairRegistration(execution.Registration, execution.Source.PackageName, execution.Source.Origin.Artifact.Version)
}

func attestNativeRepairObservation(original, current nativeUpdateObservation, mode string, after bool) error {
	if err := attestNativeUpdateObservation(original, current, mode, after); err != nil {
		return err
	}
	// Payload identity includes the native inode and ctime and may change during
	// replacement. The observer independently verifies every byte against the one
	// original archive. Scripts are content-only and must remain exactly equal.
	if original.BuildIDUnrelatedSHA256 != "" || current.BuildIDUnrelatedSHA256 != "" {
		return errors.New("DEB exact reinstall cannot acquire RPM build-ID authority")
	}
	if original.NativeScriptsSHA256 != current.NativeScriptsSHA256 {
		return errors.New("exact reinstall changed original native lifecycle scripts")
	}
	return nil
}

func attestNativeRepairReviewedSource(original, current nativeRepairSource) error {
	if err := validateNativeRepairSource(&original); err != nil {
		return err
	}
	if err := validateNativeRepairSource(&current); err != nil {
		return err
	}
	// A new review command has a new PID. Its exact executable must still be the
	// one originally observed. Original daemon identity remains in Observation.
	current.Tool.PID = original.Tool.PID
	current.Tool.ParentPID = original.Tool.ParentPID
	current.Tool.Start = original.Tool.Start
	if !reflect.DeepEqual(original, current) {
		return errors.New("native repair origin, artifact, tool or preserved source changed after review")
	}
	return nil
}

func nativeRepairRuntimeFile(value nativeActivationRuntimeFile, mode uint32) bool {
	id := value.Identity
	return validSHA256(value.SHA256) && id.Inode != 0 && id.Mode == 0100000|mode && id.UID == 0 && id.GID == 0 && id.Links == 1 && id.Size > 0 && id.Size <= maximumAPKExecutionHelperBytes && id.ModifiedNS >= 0 && id.ModifiedNS < 1e9 && id.ChangedNS >= 0 && id.ChangedNS < 1e9
}

func nativeRepairGate(digest string) ([]byte, error) {
	if !validSHA256(digest) {
		return nil, errors.New("native repair dispatcher requires the exact execution digest")
	}
	return []byte("#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ] || exit 1\ncase \"$1\" in pre-install|post-install|pre-remove|post-remove) ;; *) exit 1 ;; esac\nexec /var/backups/syswarden-native-repairs-v1/execution-" + digest + "/repair-helper internal-native-repair-hook --execution-plan " + digest + " --phase \"$1\"\n"), nil
}
