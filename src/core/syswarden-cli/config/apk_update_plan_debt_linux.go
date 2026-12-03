//go:build linux

package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

func apkDebtValidatePlan(plan apkDebtExecutionPlan) error {
	decode := func(raw []byte, out any) error { return nativeDebtJSON(append(bytes.Clone(raw), '\n'), out) }
	var database apkDebtDatabaseLockProposal
	if decode(plan.DatabaseLock, &database) != nil || database.Schema != "syswarden-apk-database-lock/v1" || len(database.Parents) != 4 || database.Lock.Mode != syscall.S_IFREG|0600 || database.Lock.Links != 1 || database.Lock.UID != 0 || database.Lock.GID != 0 || database.Lock.Size != 0 {
		return errors.New("APK original database lock proposal is invalid")
	}
	for i, name := range []string{".", "lib", "lib/apk", "lib/apk/db"} {
		parent := database.Parents[i]
		if parent.Path != name || parent.Absent || parent.LinkTarget != "" || len(parent.Content) != 0 || parent.Identity.Mode&syscall.S_IFMT != syscall.S_IFDIR || parent.Identity.Mode&0022 != 0 || parent.Identity.UID != 0 || parent.Identity.GID != 0 {
			return errors.New("APK original database ancestry is invalid")
		}
	}
	var hooks apkDebtNativeHookProposal
	if decode(plan.NativeHooks, &hooks) != nil || len(hooks.Entries) == 0 || apkDebtJSONDigest(hooks) != plan.NativeHooksSHA256 {
		return errors.New("APK original native hooks proposal changed")
	}
	if plan.HookDirectoryOrigin != nil {
		if plan.SourceExecutableFence != nativeDebtHistoricalFence || plan.RuntimeActivationPending || len(plan.LauncherTransfer) != 0 || plan.LauncherTransferSHA256 != "" {
			return errors.New("APK hook directory origin is outside its inactive historical execution")
		}
		if err := VerifyAPKHookDirectoryOriginInventory(plan.HookDirectoryOrigin, append(bytes.Clone(plan.NativeHooks), '\n')); err != nil {
			return err
		}
	}
	var original apkDebtOriginalPayload
	if decode(plan.OriginalPayload, &original) != nil || original.Schema != "syswarden-apk-original-runtime/v1" || original.Purpose != "retained-original-runtime-evidence-only" || apkDebtJSONDigest(original) != plan.OriginalPayloadSHA256 || !nativeDebtHex(original.PayloadSHA256) {
		return errors.New("APK original payload proposal changed")
	}
	members := map[string]bool{}
	for _, file := range original.Files {
		if !slices.Contains([]string{"bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json", "activation-contract-v1.json"}, file.Path) || members[file.Path] || !nativeDebtHex(file.SHA256) {
			return errors.New("APK original payload membership is invalid")
		}
		members[file.Path] = true
	}
	for _, name := range []string{"bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json"} {
		if !members[name] {
			return errors.New("APK original payload evidence is incomplete")
		}
	}
	var lineage apkDebtLauncherLineageProposal
	if decode(plan.LauncherLineage, &lineage) != nil {
		return errors.New("APK original launcher lineage is malformed")
	}
	if parent := plan.ManagedHookParent; parent != nil {
		if parent.Absent || parent.Device == 0 || parent.Inode == 0 || parent.Mode&syscall.S_IFMT != syscall.S_IFDIR || parent.Mode&0022 != 0 ||
			parent.Birth.Seconds <= 0 || parent.Birth.Nanoseconds >= 1e9 || !lineage.Absent || plan.HookDirectoryOrigin != nil ||
			plan.SourceExecutableFence != nativeDebtHistoricalFence || plan.RuntimeActivationPending || plan.RecoveryPreCommitRequired {
			return errors.New("APK managed hook proposal has no original protected historical parent")
		}
		if err := verifyAPKOriginalEmptyHookInventory(hooks, parent.Device, parent.Inode, parent.Mode); err != nil {
			return err
		}
	}
	if lineage.Absent {
		if lineage.ReferenceSHA256 != "" || lineage.Identity != (nativeDebtFileIdentity{}) || len(plan.LauncherTransfer) != 0 || plan.LauncherTransferSHA256 != "" {
			return errors.New("APK absent launcher lineage contains ownership transfer")
		}
	} else {
		if !nativeDebtHex(lineage.ReferenceSHA256) || lineage.Identity.Inode == 0 || lineage.Identity.Mode != syscall.S_IFREG|0600 || lineage.Identity.UID != 0 || lineage.Identity.GID != 0 || lineage.Identity.Links != 1 {
			return errors.New("APK original launcher lineage is unsafe")
		}
		var transfer apkDebtLauncherTransferProposal
		if decode(plan.LauncherTransfer, &transfer) != nil || transfer.Schema != "syswarden-apk-launcher-transfer/v1" || transfer.Purpose != "same-identity-fresh-ownership-transfer" || transfer.Lineage != lineage || apkDebtJSONDigest(transfer) != plan.LauncherTransferSHA256 {
			return errors.New("APK launcher ownership transfer differs from original lineage")
		}
	}
	if len(plan.LauncherTargets) != 0 {
		var proposal apkDebtLauncherTargetProposal
		if decode(plan.LauncherTargets, &proposal) != nil || proposal.HistoricalOwnership != nil && (plan.ManagedHookParent == nil || !lineage.Absent || plan.SourceExecutableFence != nativeDebtHistoricalFence || plan.RuntimeActivationPending) {
			return errors.New("APK historical launcher ownership is outside the reviewed migration")
		}
		if err := VerifyAPKLauncherTargetProposal(append(bytes.Clone(plan.LauncherTargets), '\n'), plan.OriginalLaunchersSHA256, plan.InventorySHA256, plan.LauncherTargetsSHA256); err != nil {
			return err
		}
	} else if plan.LauncherTargetsSHA256 != "" {
		return errors.New("APK launcher target digest has no proposal")
	}
	checksum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(plan.CandidateAPKChecksum, "Q1"))
	if err != nil || !strings.HasPrefix(plan.CandidateAPKChecksum, "Q1") || len(checksum) != 20 {
		return errors.New("APK candidate native checksum is malformed")
	}
	if plan.Installer != "/sbin/apk" || len(plan.Arguments) < 7 || !slices.Equal(plan.Arguments[:6], []string{"--no-network", "--no-cache", "--repositories-file", "/dev/null", "--overlay-from-stdin", "add"}) {
		return errors.New("APK native dispatch arguments are outside the reviewed contract")
	}
	candidate := plan.Arguments[6]
	if filepath.Clean(candidate) != candidate || filepath.Dir(candidate) != "/"+apkDebtRoot+"/"+plan.PreparationSHA256 || !strings.HasSuffix(candidate, "_x86_64.apk") || !(strings.HasPrefix(filepath.Base(candidate), "syswarden_") || strings.HasPrefix(filepath.Base(candidate), "syswarden-base_")) {
		return errors.New("APK candidate path differs from its preparation")
	}
	previous := -1
	for _, name := range plan.Arguments[7:] {
		index := slices.Index([]string{"e2fsprogs-extra", "libqrencode-tools", "rsyslog", "rsyslog-uxsock", "wireguard-tools"}, name)
		if index <= previous {
			return errors.New("APK retained dependency arguments are unreviewed or unordered")
		}
		previous = index
	}
	return nil
}

// VerifyAPKLauncherTargetProposal checks immutable proposal bytes. Only the
// live coordinator can bind current file descriptors to an execution approval.
func VerifyAPKLauncherTargetProposal(raw []byte, original, inventory, digest string) error {
	var targets apkDebtLauncherTargetProposal
	if !nativeDebtHex(original) || !nativeDebtHex(inventory) || nativeDebtJSON(raw, &targets) != nil || targets.OriginalSnapshotSHA256 != original || targets.InventorySHA256 != inventory || nativeDebtDigest(raw) != digest {
		return errors.New("APK launcher target proposal changed")
	}
	switch targets.Schema {
	case "syswarden-apk-launcher-targets/v1":
		if targets.OriginalObjects != nil || targets.HistoricalOwnership != nil {
			return errors.New("historical APK launcher proposal contains unsupported object bindings")
		}
	case "syswarden-apk-launcher-targets/v2", APKHistoricalLauncherTargetSchema:
		if targets.Schema == APKHistoricalLauncherTargetSchema {
			if err := validateHistoricalLauncherTarget(targets); err != nil {
				return err
			}
		} else if targets.Purpose != "upgrade-direct-targets-only" || targets.HistoricalOwnership != nil {
			return errors.New("APK direct target approval contains unexpected ownership")
		}
		objects := targets.OriginalObjects
		if objects == nil || !nativeDebtHex(objects.BinNamesSHA256) || !nativeDebtHex(objects.HandleSHA256[0]) || !nativeDebtHex(objects.HandleSHA256[1]) || objects.HandleSHA256[0] == objects.HandleSHA256[1] {
			return errors.New("APK launcher target proposal has invalid object or directory inventory bindings")
		}
		for i, alias := range targets.Aliases {
			handle := objects.AliasHandleSHA256[i]
			if alias.Absent && handle != "" || !alias.Absent && !nativeDebtHex(handle) {
				return errors.New("APK launcher target proposal has an inconsistent alias generation")
			}
		}
	default:
		return errors.New("APK launcher target proposal schema is unavailable")
	}
	return nil
}
