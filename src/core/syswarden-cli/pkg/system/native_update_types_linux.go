//go:build linux

package system

const nativeUpdateRoot = "/var/backups/syswarden-native-updates-v1"
const nativeUpdateProtocol = "source-and-candidate-bound-native-preservation-v1"

const nativeUpdateDEBPostInvokeSource = "source-and-candidate-bound-native-preservation-deb-post-invoke-v1"

func nativeDEBCooperativeSource(contract string) bool {
	return contract == nativeUpdateProtocol || contract == nativeUpdateDEBPostInvokeSource
}

// NativeUpdateRequest separates preservation mode and both authenticated
// artifacts. A bundle selects local bytes only and never permits fallback.
type NativeUpdateRequest struct {
	rpmRepair        *rpmRescueRepairAuthority
	Mode             string
	SourceBundle     string
	SourceVersion    string
	CandidateBundle  string
	CandidateVersion string
}

type NativeUpdateReview struct {
	SHA256                   string
	Record                   []byte
	RuntimeActivationPending bool
}
type NativeUpdateResult struct {
	ExecutionSHA256          string
	RuntimeActivationPending bool
}

type nativeUpdateArtifactRecord struct {
	Version         string              `json:"version"`
	Artifact        updateArtifact      `json:"artifact"`
	ManifestSHA256  string              `json:"manifest_sha256"`
	SignatureSHA256 string              `json:"signature_sha256"`
	Archive         nativeUpdateArchive `json:"archive"`
}
type nativeUpdateObservation struct {
	ServiceDefinitions     []nativeUpdateUnitDefinition `json:"service_definitions,omitempty"`
	ServiceReloadPending   []string                     `json:"service_reload_pending,omitempty"`
	HostSHA256             string                       `json:"host_sha256"`
	AdministratorSHA256    string                       `json:"administrator_sha256"`
	PackagesSHA256         string                       `json:"packages_sha256"`
	ReasonsSHA256          string                       `json:"reasons_sha256"`
	SourcePayloadSHA256    string                       `json:"source_payload_sha256"`
	PayloadMetadataSHA256  string                       `json:"payload_metadata_sha256"`
	BuildIDUnrelatedSHA256 string                       `json:"build_id_unrelated_sha256,omitempty"`
	NativeScriptsSHA256    string                       `json:"native_scripts_sha256"`
	Core                   *apkNativeProcess            `json:"core,omitempty"`
}
type nativeUpdatePreparation struct {
	rpmRepair    *rpmRescueRepairAuthority
	historical   *nativeHistoricalExecutable
	retainedPath string
	rpmState     *nativeRPMStateObservation

	RPMRepairAuthoritySHA256 string                     `json:"rpm_repair_authority_sha256,omitempty"`
	Schema                   string                     `json:"schema"`
	Mode                     string                     `json:"mode"`
	PackageName              string                     `json:"package_name"`
	Format                   string                     `json:"format"`
	SourceContract           string                     `json:"source_contract"`
	RPMHeaders               []nativeRPMPreparedPackage `json:"rpm_headers,omitempty"`
	RPMBuildIDs              *nativeUpdateBuildIDPlan   `json:"rpm_build_ids,omitempty"`
	Source                   nativeUpdateArtifactRecord `json:"source"`
	Candidate                nativeUpdateArtifactRecord `json:"candidate"`
	Original                 nativeUpdateObservation    `json:"original"`
	RuntimeActivationPending bool                       `json:"runtime_activation_pending"`
}
type nativeUpdateExecution struct {
	RPMContract           *nativeRPMExecutionContract `json:"rpm_contract,omitempty"`
	SourceExecutableFence string                      `json:"source_executable_fence,omitempty"`

	Schema                   string                  `json:"schema"`
	PreparationSHA256        string                  `json:"preparation_sha256"`
	Mode                     string                  `json:"mode"`
	PackageName              string                  `json:"package_name"`
	Format                   string                  `json:"format"`
	SourceContract           string                  `json:"source_contract"`
	Original                 nativeUpdateObservation `json:"original"`
	SourceArtifactSHA256     string                  `json:"source_artifact_sha256"`
	CandidateArtifactSHA256  string                  `json:"candidate_artifact_sha256"`
	CandidateCLISHA256       string                  `json:"candidate_cli_sha256"`
	RuntimeActivationPending bool                    `json:"runtime_activation_pending"`
}

type nativeUpdateNativeResult struct {
	Schema          string           `json:"schema"`
	ExecutionSHA256 string           `json:"execution_sha256"`
	Native          apkNativeProcess `json:"native"`
	ExitCode        int              `json:"exit_code"`
	Completed       bool             `json:"completed"`
	OutputSHA256    string           `json:"output_sha256"`
}
type nativeUpdateResourcesClosed struct {
	Schema           string `json:"schema"`
	ExecutionSHA256  string `json:"execution_sha256"`
	NativeExited     bool   `json:"native_exited"`
	SocketAbsent     bool   `json:"socket_absent"`
	DispatcherAbsent bool   `json:"dispatcher_absent"`
}
type nativeUpdateTerminalClosed struct {
	Schema                   string            `json:"schema"`
	ExecutionSHA256          string            `json:"execution_sha256"`
	Mode                     string            `json:"mode"`
	RuntimeActivationPending bool              `json:"runtime_activation_pending"`
	Records                  map[string]string `json:"records"`
}
