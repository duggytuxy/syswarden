//go:build linux

package config

import "encoding/json"

// These immutable record types mirror the APK producer. Opaque proposals remain
// hash-bound inputs; no part of this read-only consumer grants native effects.
type apkDebtExecutionPlan struct {
	ManagedHookParent         *apkDebtManagedHookParent `json:"managed_hook_parent,omitempty"`
	HookDirectoryOrigin       *APKHookDirectoryOrigin   `json:"hook_directory_origin,omitempty"`
	RecoveryPreCommitRequired bool                      `json:"recovery_pre_commit_required,omitempty"`
	SourceExecutableFence     string                    `json:"source_executable_fence,omitempty"`
	RuntimeActivationPending  bool                      `json:"runtime_activation_pending,omitempty"`
	DatabaseLock              json.RawMessage           `json:"database_lock"`
	LauncherLineage           json.RawMessage           `json:"launcher_lineage"`
	LauncherTransfer          json.RawMessage           `json:"launcher_transfer,omitempty"`
	LauncherTransferSHA256    string                    `json:"launcher_transfer_sha256,omitempty"`
	NativeHooks               json.RawMessage           `json:"native_hooks"`
	NativeHooksSHA256         string                    `json:"native_hooks_sha256"`
	OriginalPayload           json.RawMessage           `json:"original_payload"`
	OriginalPayloadSHA256     string                    `json:"original_payload_sha256"`
	LauncherTargets           json.RawMessage           `json:"launcher_targets,omitempty"`
	LauncherTargetsSHA256     string                    `json:"launcher_targets_sha256,omitempty"`
	Schema                    string                    `json:"schema"`
	PreparationSHA256         string                    `json:"preparation_sha256"`
	CandidateAPKChecksum      string                    `json:"candidate_apk_checksum"`
	CandidateSHA256           string                    `json:"candidate_sha256"`
	CandidateCLISHA256        string                    `json:"candidate_cli_sha256"`
	CandidateCapabilitySHA256 string                    `json:"candidate_capability_sha256"`
	InventorySHA256           string                    `json:"inventory_sha256"`
	EffectPlanSHA256          string                    `json:"effect_plan_sha256"`
	OriginalLaunchersSHA256   string                    `json:"original_launchers_sha256"`
	OverlaySHA256             string                    `json:"overlay_sha256"`
	Installer                 string                    `json:"installer"`
	Arguments                 []string                  `json:"arguments"`
	ProductAccepted           bool                      `json:"product_accepted"`
}

type apkDebtExecutionApproval struct {
	Schema              string `json:"schema"`
	Purpose             string `json:"purpose"`
	ExecutionPlanSHA256 string `json:"execution_plan_sha256"`
	EffectPlanSHA256    string `json:"effect_plan_sha256"`
}

type apkDebtExecutionEvent struct {
	SourceFenceSHA256     string `json:"source_fence_sha256,omitempty"`
	NativeHandoffSHA256   string `json:"native_handoff_sha256,omitempty"`
	Schema                string `json:"schema"`
	State                 string `json:"state"`
	PlanSHA256            string `json:"plan_sha256"`
	ApprovalSHA256        string `json:"approval_sha256"`
	LauncherReceiptSHA256 string `json:"launcher_receipt_sha256,omitempty"`
	ObservationSHA256     string `json:"observation_sha256,omitempty"`
	Failure               string `json:"failure,omitempty"`
	ProductAccepted       bool   `json:"product_accepted"`
}

type apkDebtExecutionObservation struct {
	Schema                    string `json:"schema"`
	CandidateVersion          string `json:"candidate_version"`
	CandidateCLISHA256        string `json:"candidate_cli_sha256"`
	CandidateCapabilitySHA256 string `json:"candidate_capability_sha256"`
	HostSnapshotSHA256        string `json:"host_snapshot_sha256"`
}

type apkDebtNativeHandoffRecord struct {
	RecoveryPreCommitRequired bool                       `json:"recovery_pre_commit_required,omitempty"`
	Schema                    string                     `json:"schema"`
	PlanSHA256                string                     `json:"plan_sha256"`
	ApprovalSHA256            string                     `json:"approval_sha256"`
	Helper                    nativeDebtRuntimeFile      `json:"helper"`
	Coordinator               nativeDebtFenceProcess     `json:"coordinator"`
	Hook                      apkDebtTransitionHostEntry `json:"hook"`
	Active                    apkDebtTransitionHostEntry `json:"active_dispatcher"`
}

type apkDebtNativeHookPacket struct {
	Schema        string `json:"schema"`
	PlanSHA256    string `json:"plan_sha256"`
	HandoffSHA256 string `json:"handoff_sha256"`
	Phase         string `json:"phase"`
	Status        string `json:"status"`
}

type apkDebtNativeHookAcknowledgment struct {
	DatabaseSHA256 string                  `json:"database_sha256,omitempty"`
	Request        apkDebtNativeHookPacket `json:"request"`
	Native         nativeDebtFenceProcess  `json:"native"`
	Helper         nativeDebtFenceProcess  `json:"helper"`
}

type apkDebtLauncherCustodyBinding struct {
	PlanSHA256                string `json:"plan_sha256"`
	ApprovalSHA256            string `json:"approval_sha256"`
	CandidateSHA256           string `json:"candidate_sha256"`
	CandidateCLISHA256        string `json:"candidate_cli_sha256"`
	CandidateCapabilitySHA256 string `json:"candidate_capability_sha256"`
	InventorySHA256           string `json:"inventory_sha256"`
	OriginalSnapshotSHA256    string `json:"original_snapshot_sha256"`
}

type apkDebtLauncherEvidence struct {
	Absent        bool                   `json:"absent"`
	Identity      nativeDebtFileIdentity `json:"identity"`
	ContentSHA256 string                 `json:"content_sha256,omitempty"`
	LinkTarget    string                 `json:"link_target,omitempty"`
}

type apkDebtLauncherEntry struct {
	Path              string                  `json:"path"`
	Disposition       string                  `json:"disposition"`
	Original          apkDebtLauncherEvidence `json:"original"`
	Committed         apkDebtLauncherEvidence `json:"committed"`
	CreationSHA256    string                  `json:"creation_sha256,omitempty"`
	ProductDependency bool                    `json:"product_dependency"`
}

type apkDebtLauncherParent struct {
	Path     string                 `json:"path"`
	Identity nativeDebtFileIdentity `json:"identity"`
}

type apkDebtLauncherReceipt struct {
	Schema                  string                        `json:"schema"`
	Purpose                 string                        `json:"purpose"`
	Binding                 apkDebtLauncherCustodyBinding `json:"binding"`
	PreparedSHA256          string                        `json:"prepared_sha256"`
	TargetProposalSHA256    string                        `json:"target_proposal_sha256,omitempty"`
	TargetObservationSHA256 string                        `json:"target_observation_sha256,omitempty"`
	TargetOriginalsSHA256   string                        `json:"target_originals_sha256,omitempty"`
	TransferSHA256          string                        `json:"transfer_sha256,omitempty"`
	Parents                 [4]apkDebtLauncherParent      `json:"parents"`
	Aliases                 [2]apkDebtLauncherEntry       `json:"aliases"`
}

type apkDebtRecoveryPreCommitObservation struct {
	Acknowledgment        apkDebtNativeHookAcknowledgment `json:"acknowledgment"`
	OriginalRuntimeSHA256 string                          `json:"original_runtime_sha256"`
}

type apkDebtNativeResultRecord struct {
	RecoveryPreCommit *apkDebtRecoveryPreCommitObservation `json:"recovery_pre_commit,omitempty"`
	Schema            string                               `json:"schema"`
	PlanSHA256        string                               `json:"plan_sha256"`
	ApprovalSHA256    string                               `json:"approval_sha256"`
	HandoffSHA256     string                               `json:"handoff_sha256"`
	OutputSHA256      string                               `json:"output_sha256"`
	Acknowledgments   [4]string                            `json:"acknowledgments"`
	NativeExited      bool                                 `json:"native_exited"`
}

type apkDebtTerminalClosureRecord struct {
	Schema                    string `json:"schema"`
	PlanSHA256                string `json:"plan_sha256"`
	HandoffSHA256             string `json:"handoff_sha256"`
	LauncherReceiptSHA256     string `json:"launcher_receipt_sha256"`
	FinalizedSHA256           string `json:"finalized_sha256"`
	RecoveryApprovalSHA256    string `json:"recovery_approval_sha256,omitempty"`
	HookDirectoryMarkerSHA256 string `json:"hook_directory_marker_sha256,omitempty"`
	ManagedHookSHA256         string `json:"managed_hook_sha256,omitempty"`
}

type apkDebtTerminalGateRetirement struct {
	Schema     string                     `json:"schema"`
	Name       string                     `json:"name"`
	Quarantine string                     `json:"quarantine"`
	Parent     nativeDebtFileIdentity     `json:"parent"`
	Original   apkDebtTransitionHostEntry `json:"original"`
}

type apkDebtTransitionHostEntry struct {
	Path       string                 `json:"path"`
	Identity   nativeDebtFileIdentity `json:"identity"`
	Absent     bool                   `json:"absent,omitempty"`
	LinkTarget string                 `json:"link_target,omitempty"`
	Content    []byte                 `json:"content,omitempty"`
}

type apkDebtInactiveRecoveryReview struct {
	Schema            string            `json:"schema"`
	ExecutionSHA256   string            `json:"execution_sha256"`
	PreparationSHA256 string            `json:"preparation_sha256"`
	EffectSHA256      string            `json:"effect_sha256"`
	Evidence          map[string]string `json:"evidence"`
	Action            string            `json:"action"`
}
