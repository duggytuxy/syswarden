//go:build linux

package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"syscall"
)

const APKHistoricalLauncherTargetSchema = "syswarden-apk-launcher-targets/v3"
const APKHistoricalLauncherTargetPurpose = "upgrade-direct-targets-and-retire-reviewed-source-aliases"
const APKHistoricalLauncherDisposition = "historical-native-owned"

// APKHistoricalLauncherOwnership identifies the authenticated source of both
// aliases. The enclosing v3 proposal also binds their exact object handles.
type APKHistoricalLauncherOwnership struct {
	SourceArchiveSHA256      string `json:"source_archive_sha256"`
	SourceManifestSHA256     string `json:"source_manifest_sha256"`
	SourceRegistrationSHA256 string `json:"source_registration_sha256"`
	SourceAPKChecksum        string `json:"source_apk_checksum"`
}

var historicalAPKAliasPaths = [2]string{"usr/local/bin/syswarden", "usr/local/bin/syswarden-tui"}
var historicalAPKAliasTargets = [2]string{"/opt/syswarden/bin/syswarden-cli", "/opt/syswarden/bin/syswarden-tui"}

func validateHistoricalLauncherTarget(proposal apkDebtLauncherTargetProposal) error {
	source := proposal.HistoricalOwnership
	if proposal.Purpose != APKHistoricalLauncherTargetPurpose || source == nil || !nativeDebtHex(source.SourceArchiveSHA256) || !nativeDebtHex(source.SourceManifestSHA256) || !nativeDebtHex(source.SourceRegistrationSHA256) || proposal.OriginalObjects == nil {
		return errors.New("APK source alias ownership lacks authenticated native and release identities")
	}
	value, ok := strings.CutPrefix(source.SourceAPKChecksum, "Q1")
	digest, err := base64.StdEncoding.Strict().DecodeString(value)
	if !ok || err != nil || len(digest) != 20 || base64.StdEncoding.EncodeToString(digest) != value {
		return errors.New("APK source alias registration checksum is invalid")
	}
	objects := proposal.OriginalObjects.AliasHandleSHA256
	for i, alias := range proposal.Aliases {
		id := alias.Identity
		if alias.Absent || alias.ContentSHA256 != "" || alias.LinkTarget != historicalAPKAliasTargets[i] || id.Device == 0 || id.Inode == 0 || id.Mode != syscall.S_IFLNK|0777 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Size != int64(len(alias.LinkTarget)) || !nativeDebtHex(objects[i]) || objects[0] == objects[1] {
			return errors.New("APK historical source alias is not the reviewed canonical generation")
		}
	}
	return nil
}

func verifyHistoricalLauncherReceipt(plan apkDebtExecutionPlan, prepared, receipt apkDebtLauncherReceipt) error {
	var targets apkDebtLauncherTargetProposal
	if len(plan.LauncherTargets) != 0 && nativeDebtJSON(append(bytes.Clone(plan.LauncherTargets), '\n'), &targets) != nil {
		return errors.New("APK launcher authority is malformed")
	}
	for i, alias := range receipt.Aliases {
		if targets.HistoricalOwnership == nil {
			if alias.Disposition == APKHistoricalLauncherDisposition || prepared.Aliases[i].Disposition == APKHistoricalLauncherDisposition {
				return errors.New("APK retained launcher has no historical ownership approval")
			}
			continue
		}
		if targets.Schema != APKHistoricalLauncherTargetSchema || validateHistoricalLauncherTarget(targets) != nil || receipt.TargetProposalSHA256 != plan.LauncherTargetsSHA256 || prepared.TargetProposalSHA256 != receipt.TargetProposalSHA256 ||
			alias.Disposition != APKHistoricalLauncherDisposition || alias.Path != historicalAPKAliasPaths[i] || alias.CreationSHA256 != "" || !alias.ProductDependency || alias != prepared.Aliases[i] || alias.Original != targets.Aliases[i] || alias.Committed != alias.Original {
			return errors.New("APK historical launcher receipt differs from the explicit source ownership approval")
		}
	}
	return nil
}

type apkDebtHistoricalLauncherQuarantine struct {
	Schema        string                  `json:"schema"`
	Purpose       string                  `json:"purpose"`
	ReceiptSHA256 string                  `json:"receipt_sha256"`
	Path          string                  `json:"path"`
	Name          string                  `json:"name"`
	Evidence      apkDebtLauncherEvidence `json:"evidence"`
}

// Only the original retirement and both v3 custody records extend the
// inventory for a separate, authenticated operator preservation request.
// The calling lifecycle controller also checks both public and quarantine
// names for absence while it holds the original lifecycle and database locks.
func historicalLauncherRetirementInventory(r *apkDebtReader, plan apkDebtExecutionPlan) ([]string, error) {
	var targets apkDebtLauncherTargetProposal
	if len(plan.LauncherTargets) == 0 {
		return nil, nil
	}
	if err := nativeDebtJSON(append(bytes.Clone(plan.LauncherTargets), '\n'), &targets); err != nil {
		return nil, err
	}
	if targets.HistoricalOwnership == nil {
		return nil, nil
	}
	if plan.ManagedHookParent == nil || targets.Schema != APKHistoricalLauncherTargetSchema {
		return nil, errors.New("historical launcher quarantine has no managed source authority")
	}
	var receipt, prepared apkDebtLauncherReceipt
	if err := r.decode("launcher-prepared.json", &prepared); err != nil {
		return nil, err
	}
	if err := r.decode("launcher-custody.json", &receipt); err != nil {
		return nil, err
	}
	if err := verifyHistoricalLauncherReceipt(plan, prepared, receipt); err != nil {
		return nil, err
	}
	digest := r.digest("launcher-custody.json")
	var retirement struct {
		Schema        string                  `json:"schema"`
		Purpose       string                  `json:"purpose"`
		ReceiptSHA256 string                  `json:"receipt_sha256"`
		Barrier       apkDebtLauncherEvidence `json:"barrier"`
	}
	if err := r.decode("launcher-retirement.json", &retirement); err != nil {
		return nil, err
	}
	if retirement.Schema != "syswarden-apk-launcher-custody/v1" || retirement.Purpose != "owned-launcher-retirement" || retirement.ReceiptSHA256 != digest {
		return nil, errors.New("historical launcher quarantine differs from its original retirement")
	}
	names := []string{"launcher-quarantine-cli.json", "launcher-quarantine-tui.json"}
	previous := ""
	for i, name := range names {
		var q apkDebtHistoricalLauncherQuarantine
		if err := r.decode(name, &q); err != nil {
			return nil, err
		}
		suffix, ok := strings.CutPrefix(q.Name, ".syswarden-apk-retire-")
		nonce, err := hex.DecodeString(suffix)
		if q.Schema != retirement.Schema || q.Purpose != "owned-launcher-quarantine" || q.ReceiptSHA256 != digest || q.Path != receipt.Aliases[i].Path || q.Evidence != receipt.Aliases[i].Committed || !ok || err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != suffix || previous == q.Name {
			return nil, errors.New("historical launcher quarantine differs from its exact approved alias")
		}
		previous = q.Name
	}
	return names, nil
}
