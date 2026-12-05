//go:build linux

package system

// NativeRepairRequest selects only existing authenticated terminal update
// provenance. It accepts no arbitrary same-version archive or update approval.
type NativeRepairRequest struct {
	Mode               string
	OriginUpdateSHA256 string
}

const (
	nativeRepairOperation = "exact-reinstall"
	nativeRepairSourceV1  = "syswarden-native-repair-source/v1"
	nativeRepairSourceV2  = "syswarden-native-repair-source/v2"
)

type nativeRepairOrigin struct {
	Schema                  string                     `json:"schema"`
	UpdateExecutionSHA256   string                     `json:"update_execution_sha256"`
	UpdatePreparationSHA256 string                     `json:"update_preparation_sha256"`
	TerminalClosureSHA256   string                     `json:"terminal_closure_sha256"`
	Artifact                nativeUpdateArtifactRecord `json:"artifact"`
	// Derived from the authenticated closed update whenever the origin is read.
	// A retained repair record cannot select its own provenance.
	freshSourceSchema string
}

// This is fresh source evidence, not a review, approval or execution record.
// It neither reopens the origin update nor grants activation permission.
type nativeRepairSource struct {
	Schema           string                  `json:"schema"`
	Operation        string                  `json:"operation"`
	Mode             string                  `json:"mode"`
	PackageName      string                  `json:"package_name"`
	Format           string                  `json:"format"`
	Origin           nativeRepairOrigin      `json:"origin"`
	DEBRemovalPolicy string                  `json:"deb_removal_policy,omitempty"`
	Tool             apkNativeProcess        `json:"tool"`
	Observation      nativeUpdateObservation `json:"observation"`
}

func (s *nativeRepairSource) validSchema() bool {
	return s.Schema == nativeRepairSourceV1 || (s.Schema == nativeRepairSourceV2 &&
		s.Origin.freshSourceSchema == nativeRepairSourceV2 && s.Format == packageFormatDEB &&
		s.PackageName == "syswarden" && s.Origin.Artifact.Artifact.PackageName == s.PackageName)
}

const nativeRepairRoot = "/var/backups/syswarden-native-repairs-v1"

type NativeRepairReview struct {
	SHA256                       string
	Record                       []byte
	ActivationAuthorityUnchanged bool
}

type NativeRepairResult struct {
	ExecutionSHA256              string
	ActivationAuthorityUnchanged bool
}

type nativeRepairPreparation struct {
	Schema                       string                      `json:"schema"`
	Operation                    string                      `json:"operation"`
	Source                       nativeRepairSource          `json:"source"`
	Registration                 nativeRepairRegistration    `json:"registration"`
	NativeManager                nativeActivationRuntimeFile `json:"native_manager"`
	PreparedAtUnix               int64                       `json:"prepared_at_unix"`
	ExpiresAtUnix                int64                       `json:"expires_at_unix"`
	ActivationAuthorityUnchanged bool                        `json:"activation_authority_unchanged"`
}
