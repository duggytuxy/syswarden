//go:build linux

package config

// These wire types deliberately belong to the independent debt consumer. The
// repair coordinator must serialize the exact same contract; unknown fields,
// other operations and old update approvals cannot acquire repair authority.
type nativeRepairDebtRegistration struct {
	Name         string `json:"name"`
	Selection    string `json:"selection"`
	Flag         string `json:"flag"`
	State        string `json:"state"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}
type nativeRepairDebtMember struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Mode   int64  `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Target string `json:"target,omitempty"`
}
type nativeRepairDebtScript struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type nativeRepairDebtArchive struct {
	Members            []nativeRepairDebtMember `json:"members"`
	Scripts            []nativeRepairDebtScript `json:"scripts"`
	MetadataSHA256     string                   `json:"metadata_sha256"`
	DependenciesSHA256 string                   `json:"dependencies_sha256"`
}
type nativeRepairDebtReleaseArtifact struct {
	PackageName  string `json:"package_name,omitempty"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Format       string `json:"format"`
	Filename     string `json:"filename"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
}

type nativeRepairDebtArtifact struct {
	Version         string                          `json:"version"`
	Artifact        nativeRepairDebtReleaseArtifact `json:"artifact"`
	ManifestSHA256  string                          `json:"manifest_sha256"`
	SignatureSHA256 string                          `json:"signature_sha256"`
	Archive         nativeRepairDebtArchive         `json:"archive"`
}
type nativeRepairDebtOrigin struct {
	Schema                  string                   `json:"schema"`
	UpdateExecutionSHA256   string                   `json:"update_execution_sha256"`
	UpdatePreparationSHA256 string                   `json:"update_preparation_sha256"`
	TerminalClosureSHA256   string                   `json:"terminal_closure_sha256"`
	Artifact                nativeRepairDebtArtifact `json:"artifact"`
}
type nativeRepairDebtUnitPart struct {
	Path               string                 `json:"path"`
	SHA256             string                 `json:"sha256"`
	Identity           nativeDebtFileIdentity `json:"identity"`
	PackageReplacement bool                   `json:"package_replacement,omitempty"`
}
type nativeRepairDebtUnitDirectory struct {
	Path     string                 `json:"path"`
	Identity nativeDebtFileIdentity `json:"identity"`
	Members  []string               `json:"members"`
}
type nativeRepairDebtUnitDefinition struct {
	Unit         string                          `json:"unit"`
	LoadedSHA256 string                          `json:"loaded_sha256"`
	Parts        []nativeRepairDebtUnitPart      `json:"parts"`
	Directories  []nativeRepairDebtUnitDirectory `json:"directories"`
}
type nativeRepairDebtObservation struct {
	ServiceDefinitions     []nativeRepairDebtUnitDefinition `json:"service_definitions,omitempty"`
	ServiceReloadPending   []string                         `json:"service_reload_pending,omitempty"`
	HostSHA256             string                           `json:"host_sha256"`
	AdministratorSHA256    string                           `json:"administrator_sha256"`
	PackagesSHA256         string                           `json:"packages_sha256"`
	ReasonsSHA256          string                           `json:"reasons_sha256"`
	SourcePayloadSHA256    string                           `json:"source_payload_sha256"`
	PayloadMetadataSHA256  string                           `json:"payload_metadata_sha256"`
	BuildIDUnrelatedSHA256 string                           `json:"build_id_unrelated_sha256,omitempty"`
	NativeScriptsSHA256    string                           `json:"native_scripts_sha256"`
	Core                   *nativeDebtFenceProcess          `json:"core,omitempty"`
}
type nativeRepairDebtSource struct {
	Schema           string                      `json:"schema"`
	Operation        string                      `json:"operation"`
	Mode             string                      `json:"mode"`
	PackageName      string                      `json:"package_name"`
	Format           string                      `json:"format"`
	Origin           nativeRepairDebtOrigin      `json:"origin"`
	DEBRemovalPolicy string                      `json:"deb_removal_policy,omitempty"`
	Tool             nativeDebtFenceProcess      `json:"tool"`
	Observation      nativeRepairDebtObservation `json:"observation"`
}
type nativeRepairDebtExecution struct {
	Schema                       string                       `json:"schema"`
	Operation                    string                       `json:"operation"`
	PreparationSHA256            string                       `json:"preparation_sha256"`
	Source                       nativeRepairDebtSource       `json:"source"`
	Registration                 nativeRepairDebtRegistration `json:"registration"`
	NativeManager                nativeDebtRuntimeFile        `json:"native_manager"`
	ActivationAuthorityUnchanged bool                         `json:"activation_authority_unchanged"`
}
type nativeRepairDebtApproval struct {
	Schema          string `json:"schema"`
	ExecutionSHA256 string `json:"execution_sha256"`
	Purpose         string `json:"purpose"`
}
type nativeRepairDebtArmed struct {
	Schema          string                     `json:"schema"`
	ExecutionSHA256 string                     `json:"execution_sha256"`
	ApprovalSHA256  string                     `json:"approval_sha256"`
	Coordinator     nativeDebtFenceProcess     `json:"coordinator"`
	Helper          nativeDebtRuntimeFile      `json:"helper"`
	Dispatcher      apkDebtTransitionHostEntry `json:"dispatcher"`
	Socket          nativeDebtFileIdentity     `json:"socket"`
}
type nativeRepairDebtStarted struct {
	Schema          string                 `json:"schema"`
	ExecutionSHA256 string                 `json:"execution_sha256"`
	Native          nativeDebtFenceProcess `json:"native"`
}
type nativeRepairDebtAcknowledgment struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	ArmedSHA256     string                      `json:"armed_sha256"`
	Sequence        int                         `json:"sequence"`
	Phase           string                      `json:"phase"`
	PreviousSHA256  string                      `json:"previous_sha256"`
	Native          nativeDebtFenceProcess      `json:"native"`
	Helper          nativeDebtFenceProcess      `json:"helper"`
	Receipt         *DEBRepairGenerationReceipt `json:"installed_generation,omitempty"`
}
type nativeRepairDebtResult struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	Native          nativeDebtFenceProcess      `json:"native"`
	ExitCode        int                         `json:"exit_code"`
	Completed       bool                        `json:"completed"`
	OutputSHA256    string                      `json:"output_sha256"`
	LastAckSHA256   string                      `json:"last_ack_sha256"`
	Receipt         *DEBRepairGenerationReceipt `json:"installed_generation,omitempty"`
}
type nativeRepairDebtResources struct {
	Schema           string `json:"schema"`
	ExecutionSHA256  string `json:"execution_sha256"`
	NativeExited     bool   `json:"native_exited"`
	SocketAbsent     bool   `json:"socket_absent"`
	DispatcherAbsent bool   `json:"dispatcher_absent"`
}
type nativeRepairDebtClosure struct {
	Schema                       string            `json:"schema"`
	Operation                    string            `json:"operation"`
	ExecutionSHA256              string            `json:"execution_sha256"`
	Mode                         string            `json:"mode"`
	ActivationAuthorityUnchanged bool              `json:"activation_authority_unchanged"`
	Records                      map[string]string `json:"records"`
}

// A preparation can retain observations without acquiring mutation authority.
// Its timestamps only bound review/apply admission; stale history is harmless.
type nativeRepairDebtPreparation struct {
	Schema                       string                       `json:"schema"`
	Operation                    string                       `json:"operation"`
	Source                       nativeRepairDebtSource       `json:"source"`
	Registration                 nativeRepairDebtRegistration `json:"registration"`
	NativeManager                nativeDebtRuntimeFile        `json:"native_manager"`
	PreparedAtUnix               int64                        `json:"prepared_at_unix"`
	ExpiresAtUnix                int64                        `json:"expires_at_unix"`
	ActivationAuthorityUnchanged bool                         `json:"activation_authority_unchanged"`
}

type nativeRepairDebtRecovery struct {
	Schema                       string                       `json:"schema"`
	ExecutionSHA256              string                       `json:"execution_sha256"`
	Purpose                      string                       `json:"purpose"`
	Action                       string                       `json:"action"`
	Observation                  nativeRepairDebtObservation  `json:"observation"`
	Registration                 nativeRepairDebtRegistration `json:"registration"`
	Evidence                     map[string]string            `json:"evidence"`
	ActivationAuthorityUnchanged bool                         `json:"activation_authority_unchanged"`
}
type nativeRepairDebtCancelled struct {
	Schema                       string `json:"schema"`
	ExecutionSHA256              string `json:"execution_sha256"`
	RecoverySHA256               string `json:"recovery_sha256"`
	ActivationAuthorityUnchanged bool   `json:"activation_authority_unchanged"`
}
