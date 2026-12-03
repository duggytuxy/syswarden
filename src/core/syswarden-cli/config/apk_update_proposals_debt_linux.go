//go:build linux

package config

// Exact nested proposal records retain the producer schema for debt validation.
type apkDebtDatabaseLockProposal struct {
	Schema  string                       `json:"schema"`
	Parents []apkDebtTransitionHostEntry `json:"parents"`
	Lock    nativeDebtFileIdentity       `json:"lock"`
}

type apkDebtFreshLauncherParent struct {
	Path           string                 `json:"path"`
	Absent         bool                   `json:"absent"`
	Identity       nativeDebtFileIdentity `json:"identity"`
	CreationSHA256 string                 `json:"creation_sha256,omitempty"`
}

type apkDebtLauncherLifecycleReference struct {
	Schema        string `json:"schema"`
	Kind          string `json:"kind"`
	PlanSHA256    string `json:"plan_sha256"`
	ReceiptSHA256 string `json:"receipt_sha256"`
}

type apkDebtLauncherLineageProposal struct {
	Absent          bool                   `json:"absent"`
	ReferenceSHA256 string                 `json:"reference_sha256,omitempty"`
	Identity        nativeDebtFileIdentity `json:"identity"`
}

type apkDebtLauncherNativeRecord struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Checksum     string `json:"checksum"`
	RecordSHA256 string `json:"record_sha256"`
}

type apkDebtLauncherPreviousExecution struct {
	Reference      apkDebtLauncherLifecycleReference `json:"reference"`
	OriginalNative apkDebtLauncherNativeRecord       `json:"original_native"`
	Depth          int                               `json:"depth"`
	Execution      []apkDebtLauncherTransferRecord   `json:"execution_records"`
	Publication    []apkDebtLauncherTransferRecord   `json:"publication_records"`
}

type apkDebtLauncherTargetImage struct {
	Path     string                 `json:"path"`
	Identity nativeDebtFileIdentity `json:"identity"`
	SHA256   string                 `json:"sha256"`
}

type apkDebtLauncherTargetProposal struct {
	Schema                 string                              `json:"schema"`
	Purpose                string                              `json:"purpose"`
	OriginalSnapshotSHA256 string                              `json:"original_snapshot_sha256"`
	InventorySHA256        string                              `json:"inventory_sha256"`
	Parents                [3]apkDebtLauncherParent            `json:"parents"`
	Aliases                [2]apkDebtLauncherEvidence          `json:"aliases"`
	Targets                [2]apkDebtLauncherTargetReplacement `json:"targets"`
	OriginalObjects        *apkDebtLauncherTargetObjects       `json:"original_objects,omitempty"`
	HistoricalOwnership    *APKHistoricalLauncherOwnership     `json:"historical_ownership,omitempty"`
}

type apkDebtLauncherTargetObjects struct {
	HandleSHA256      [2]string `json:"handle_sha256"`
	AliasHandleSHA256 [2]string `json:"alias_handle_sha256"`
	BinNamesSHA256    string    `json:"bin_names_sha256"`
}

type apkDebtLauncherTargetReplacement struct {
	Original        apkDebtLauncherTargetImage `json:"original"`
	CandidateSHA256 string                     `json:"candidate_sha256"`
	CandidateSize   int64                      `json:"candidate_size"`
	CandidateMode   int64                      `json:"candidate_mode"`
}

type apkDebtLauncherTransferProposal struct {
	Schema    string                            `json:"schema"`
	Purpose   string                            `json:"purpose"`
	Lineage   apkDebtLauncherLineageProposal    `json:"lineage"`
	Reference apkDebtLauncherLifecycleReference `json:"reference"`
	Parents   [4]apkDebtFreshLauncherParent     `json:"parents"`
	Aliases   [2]apkDebtLauncherEntry           `json:"aliases"`
	Native    apkDebtLauncherNativeRecord       `json:"native"`
	Records   []apkDebtLauncherTransferRecord   `json:"records"`
	Previous  *apkDebtLauncherPreviousExecution `json:"previous_execution,omitempty"`
}

type apkDebtLauncherTransferRecord struct {
	Name     string                 `json:"name"`
	Identity nativeDebtFileIdentity `json:"identity"`
	SHA256   string                 `json:"sha256"`
}

type apkDebtNativeHookProposal struct {
	Entries []apkDebtTransitionHostEntry `json:"entries"`
}
