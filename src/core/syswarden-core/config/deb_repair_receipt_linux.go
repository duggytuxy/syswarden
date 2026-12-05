//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

const DEBRepairReceiptPreparationSchema = "syswarden-native-repair-preparation/v2"
const DEBRepairReceiptExecutionSchema = "syswarden-native-repair-execution/v2"

// DEBRepairGenerationReceipt binds the protected database and the signed
// inventory to the original postinstall callback and successful manager exit.
type DEBRepairGenerationReceipt struct {
	ArchiveSHA256       string `json:"archive_sha256"`
	InventorySHA256     string `json:"installed_objects_sha256"`
	CLIGenerationSHA256 string `json:"installed_cli_generation_sha256"`
}

func DEBRepairExecutionSchemaFor(preparation, policy string) (string, error) {
	switch preparation {
	case "syswarden-native-repair-preparation/v1":
		return "syswarden-native-repair-execution/v1", nil
	case DEBRepairReceiptPreparationSchema:
		if policy != "" {
			return DEBRepairReceiptExecutionSchema, nil
		}
	}
	return "", errors.New("unsupported Debian repair preparation or removal policy")
}

func ValidDEBRepairExecutionSchema(execution, policy string) bool {
	return execution == "syswarden-native-repair-execution/v1" || execution == DEBRepairReceiptExecutionSchema && policy != ""
}

func CheckDEBRepairPhaseReceipt(execution, phase, archive string, receipt *DEBRepairGenerationReceipt) error {
	required := execution == DEBRepairReceiptExecutionSchema && phase == "post-install"
	if receipt == nil && !required {
		return nil
	}
	if receipt == nil || !required || !nativeDebtHex(archive) || receipt.ArchiveSHA256 != archive || !nativeDebtHex(receipt.InventorySHA256) || !nativeDebtHex(receipt.CLIGenerationSHA256) {
		return errors.New("Debian repair generation receipt differs from the original phase or signed archive")
	}
	return nil
}

// VerifyClosedDEBRepair authenticates the terminal record set at its canonical
// location. The caller separately authenticates the signed package and files.
func VerifyClosedDEBRepair(ctx context.Context, root *os.Root, digest string) error {
	if root == nil || !nativeDebtHex(digest) || root.Name() != filepath.Join(nativeRepairDebtRoot, "execution-"+digest) {
		return errors.New("unexpected Debian repair receipt directory")
	}
	return inspectNativeRepairPositiveDebtRecords(ctx, root, digest, 0, 0)
}
