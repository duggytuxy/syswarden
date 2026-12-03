//go:build linux

package config

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"slices"
	"syscall"
)

type apkDebtOriginalRecord struct {
	Schema             string                 `json:"schema"`
	ProposalSHA256     string                 `json:"proposal_sha256"`
	PayloadSHA256      string                 `json:"payload_sha256"`
	Parent             nativeDebtFileIdentity `json:"retained_parent"`
	Files              []apkDebtOriginalEntry `json:"retained_files"`
	RecoveryAuthorized bool                   `json:"recovery_authorized"`
}

// A new publication must retain its original payload subtree as exact evidence.
// Excluding its directory name from JSON hashing never exempts its membership,
// ownership, named identities or bytes from the final admission sweep.
func verifyAPKDebtOriginalRetained(r *apkDebtReader, plan apkDebtExecutionPlan) (result error) {
	var proposal apkDebtOriginalPayload
	if nativeDebtJSON(append(bytes.Clone(plan.OriginalPayload), '\n'), &proposal) != nil {
		return errors.New("APK retained original proposal is malformed")
	}
	var record apkDebtOriginalRecord
	if err := r.decode("original-runtime.json", &record); err != nil {
		return err
	}
	if record.Schema != "syswarden-apk-original-runtime/v1" || record.ProposalSHA256 != plan.OriginalPayloadSHA256 || record.PayloadSHA256 != proposal.PayloadSHA256 || record.RecoveryAuthorized || len(record.Files) != len(proposal.Files) {
		return errors.New("APK original retained receipt differs from its proposal")
	}
	before, err := r.root.Lstat("original-runtime")
	if err != nil {
		return err
	}
	identity, err := apkDebtIdentity(before)
	if err != nil || identity != record.Parent || identity.Mode != syscall.S_IFDIR|0750 || identity.UID != r.uid || identity.GID != r.gid {
		return errors.New("APK original retained parent differs from its receipt")
	}
	root, err := r.root.OpenRoot("original-runtime")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	opened, err := root.Stat(".")
	if err != nil || !nativeDebtSameStat(before, opened) {
		return errors.New("APK retained payload parent changed while opening")
	}
	names, err := apkDebtNames(root, 8)
	if err != nil {
		return err
	}
	expected := []string{"bin", "signatures.json"}
	if len(proposal.Files) == 5 {
		expected = append(expected, "activation-contract-v1.json")
	}
	slices.Sort(expected)
	if !slices.Equal(names, expected) {
		return errors.New("APK retained original root membership changed")
	}
	binBefore, err := root.Lstat("bin")
	if err != nil {
		return err
	}
	binID, err := apkDebtIdentity(binBefore)
	if err != nil || binID.Mode != syscall.S_IFDIR|0750 || binID.UID != r.uid || binID.GID != r.gid {
		return errors.New("APK retained original bin directory is unsafe")
	}
	bin, err := root.OpenRoot("bin")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, bin.Close()) }()
	binOpened, err := bin.Stat(".")
	if err != nil || !nativeDebtSameStat(binBefore, binOpened) {
		return errors.New("APK retained original bin changed while opening")
	}
	binNames, err := apkDebtNames(bin, 4)
	if err != nil || !slices.Equal(binNames, []string{"syswarden-cli", "syswarden-core", "syswarden-tui"}) {
		return errors.New("APK retained original executable membership changed")
	}
	identities := map[string]os.FileInfo{}
	seen := map[string]bool{}
	for _, entry := range record.Files {
		var approved *apkDebtOriginalEntry
		for index := range proposal.Files {
			if proposal.Files[index].Path == entry.Path {
				approved = &proposal.Files[index]
			}
		}
		if approved == nil || seen[entry.Path] || entry.SHA256 != approved.SHA256 {
			return errors.New("APK retained original receipt has foreign or duplicate members")
		}
		seen[entry.Path] = true
		mode := os.FileMode(0750)
		if entry.Path == "signatures.json" {
			mode = 0640
		}
		if entry.Path == "activation-contract-v1.json" {
			mode = 0644
		}
		sum, info, err := apkDebtHashBackup(root, entry.Path, mode, r.uid, r.gid)
		if err != nil {
			return err
		}
		current, err := apkDebtIdentity(info)
		if err != nil || current != entry.Identity || sum != entry.SHA256 {
			return errors.New("APK retained original member differs from its receipt")
		}
		identities[entry.Path] = info
	}
	if r.afterOriginalRead != nil {
		r.afterOriginalRead()
	}
	for name, info := range identities {
		current, err := root.Lstat(name)
		if err != nil || !nativeDebtSameStat(info, current) {
			return errors.New("APK retained original named leaf changed after hashing")
		}
	}
	confirmed, err := apkDebtNames(root, 8)
	confirmedBin, binErr := apkDebtNames(bin, 4)
	final, finalErr := r.root.Lstat("original-runtime")
	finalBin, finalBinErr := root.Lstat("bin")
	if err != nil || binErr != nil || finalErr != nil || finalBinErr != nil || !reflect.DeepEqual(names, confirmed) || !reflect.DeepEqual(binNames, confirmedBin) || !nativeDebtSameStat(before, final) || !nativeDebtSameStat(binBefore, finalBin) {
		return errors.New("APK retained original directories changed before admission")
	}
	return nil
}
