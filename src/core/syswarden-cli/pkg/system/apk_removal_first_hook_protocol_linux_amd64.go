//go:build linux && amd64

package system

// New preparation records bind the exact empty repositories input. Historical
// image-only and nine-argument first-hook records have separate archive readers.
const apkRemovalFirstHookPurpose = "absent-service-image-fence-first-hook-stop-and-exact-restoration"
const apkRemovalFirstHookScopeSchema = "syswarden-apk-removal-preparation-scope/v3"
const apkRemovalFirstHookProducerProfile = "original-supervisor-fd3-interpreter-fd8-empty-repositories-and-abort/v2"
const apkRemovalFirstHookRoot = "/run/syswarden-apk-removal-first-hook-v1"
const apkRemovalFirstHookIntentSchema = "syswarden-apk-removal-first-hook-intent/v2"
const apkRemovalFirstHookBindingSchema = "syswarden-apk-removal-first-hook-binding/v2"
const apkRemovalFirstHookHeldSchema = "syswarden-apk-removal-first-hook-held/v2"
const apkRemovalFirstHookRequestSchema = "syswarden-apk-removal-preparation-request/v3"
const apkRemovalFirstHookResponseSchema = "syswarden-apk-removal-preparation-response/v3"
const apkRemovalFirstHookReceiptSchema = "syswarden-apk-removal-preparation-receipt/v3"
const apkRemovalFirstHookHeadSchema = "syswarden-apk-removal-preparation-head/v3"

// Assessment binds this exact producer and independently recognized original
// hook inventory. Runtime PIDs and challenges belong to the later actual
// generation and do not make a fresh assessment digest impossible to reproduce.
type apkRemovalFirstHookScope struct {
	Producer         string                `json:"producer"`
	GatePath         string                `json:"gate_path"`
	SourceDescriptor int                   `json:"source_descriptor"`
	NativeArguments  []string              `json:"native_arguments"`
	Hooks            apkNativeHookProposal `json:"hooks"`
	AbortOnly        bool                  `json:"abort_only"`
}

// Intent is persisted before any gate, binding or socket publication and before
// original native advancement. It grants no authority to a reader or helper.
type apkRemovalFirstHookIntent struct {
	Schema            string                       `json:"schema"`
	Challenge         string                       `json:"challenge"`
	ScopeSHA256       string                       `json:"scope_sha256"`
	SnapshotSHA256    string                       `json:"snapshot_sha256"`
	Keeper            apkNativeProcess             `json:"keeper"`
	Supervisor        apkNativeProcess             `json:"supervisor"`
	Native            apkNativeProcess             `json:"native"`
	GatePath          string                       `json:"gate_path"`
	GateContent       []byte                       `json:"gate_content"`
	BindingPath       string                       `json:"binding_path"`
	SocketPath        string                       `json:"socket_path"`
	HooksBeforeSHA256 string                       `json:"hooks_before_sha256"`
	DeadlineBootNano  int64                        `json:"deadline_boot_nano"`
	Repositories      *apkRemovalRepositoryBinding `json:"repositories,omitempty"`
}

// Binding describes actual published objects. The original process owners
// independently reproduce it; a decoded binding cannot authorize advancement.
type apkRemovalFirstHookBinding struct {
	Schema       string                    `json:"schema"`
	Intent       apkRemovalFirstHookIntent `json:"intent"`
	IntentSHA256 string                    `json:"intent_sha256"`
	Plan         apkRemovalBarrierPlan     `json:"plan"`
	PlanSHA256   string                    `json:"plan_sha256"`
}

// Held is recorded only after actual credentialed helper observation and the
// original tracer's joined native/helper handles. NativeResume is false in
// receipts1-8, true in receipts9-16. Package erase and hook ACK are always false.
type apkRemovalFirstHookHeld struct {
	Schema        string                       `json:"schema"`
	Binding       apkRemovalFirstHookBinding   `json:"binding"`
	HandoffSHA256 string                       `json:"handoff_sha256"`
	Observation   apkRemovalBarrierObservation `json:"observation"`
}

func apkRemovalPreparationSchemas(scope apkRemovalPreparationScope) (request, response, receipt, head string) {
	if scope.Purpose == apkRemovalFirstHookPurpose {
		return apkRemovalFirstHookRequestSchema, apkRemovalFirstHookResponseSchema, apkRemovalFirstHookReceiptSchema, apkRemovalFirstHookHeadSchema
	}
	return apkRemovalPreparationRequestSchema, apkRemovalPreparationResponseSchema, apkRemovalPreparationReceiptSchema, apkRemovalPreparationHeadSchema
}
func apkRemovalPreparationTerminalSequence(scope apkRemovalPreparationScope) uint64 {
	if scope.Purpose == apkRemovalFirstHookPurpose {
		return 16
	}
	return 14
}
