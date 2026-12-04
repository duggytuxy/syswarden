//go:build linux

package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"syscall"
)

const nativeRepairDebtRecoveryPurpose = "explicit-native-repair-recovery-without-replay"

// VerifyNativeRepairRecoveryOtherDebt is a read-only exclusion for one exact
// recovery target. It grants no mutation permission: the recovery controller
// must authenticate origin, original result, live absence and separate approval.
func VerifyNativeRepairRecoveryOtherDebt(ctx context.Context, digest string) error {
	return verifyNativeRepairRecoveryOtherDebt(ctx, digest, "")
}

// VerifyNativeRepairPartialOtherDebt rechecks all other debt while observing
// the exact failed repair's dispatcher. It grants no closure or mutation.
func VerifyNativeRepairPartialOtherDebt(ctx context.Context, digest string) error {
	return verifyNativeRepairRecoveryOtherDebt(ctx, digest, digest)
}

func verifyNativeRepairRecoveryOtherDebt(ctx context.Context, digest, partialGate string) error {
	if ctx == nil || !nativeDebtHex(digest) {
		return errors.New("native repair recovery exclusion requires an exact execution")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := VerifyAPKUpdateDebt(ctx); err != nil {
		return err
	}
	for _, name := range []string{"/var", "/var/backups"} {
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		status, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || status.Uid != 0 || status.Gid != 0 {
			return errors.New("native repair recovery ancestry is unsafe")
		}
	}
	if err := verifyNativeRepairDebtExceptExecutionAt(ctx, nativeRepairDebtRoot, 0, 0, digest, partialGate); err != nil {
		return err
	}
	return verifyNativeUpdateDebtForRepairRecoveryAt(ctx, nativeUpdateDebtRoot, 0, 0, digest)
}

func nativeRepairDebtRecoveryGate(root *os.Root, digest string, uid, gid uint32) (result error) {
	file, err := root.OpenFile("active-hook", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	before, err := file.Stat()
	if err != nil {
		return err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	expected := nativeRepairDebtGate(digest)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != 0700 || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || st.Size != int64(len(expected)) || st.Size <= 0 || st.Size > 8192 {
		return errors.New("native repair recovery dispatcher is unprotected or foreign")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 8193))
	after, statErr := file.Stat()
	named, namedErr := root.Lstat("active-hook")
	if err != nil || statErr != nil || namedErr != nil || !bytes.Equal(raw, expected) || !nativeDebtSameStat(before, after) || !nativeDebtSameStat(before, named) {
		return errors.New("native repair recovery dispatcher changed or names another execution")
	}
	return nil
}

func nativeRepairDebtRecoveryEvidence(action string, phases []string) []string {
	names := []string{"execution-plan.json", "execution-approval.json"}
	if action == "finalize-positive-result" {
		names = append(names, "armed.json", "native-started.json", "native-result.json", "native-output.log")
		for _, phase := range phases {
			names = append(names, "native-hook-"+phase+".json")
		}
	}
	return names
}

func validateNativeRepairDebtRecovery(recovery nativeRepairDebtRecovery, digest string, plan nativeRepairDebtExecution, action string, observation nativeRepairDebtObservation, records map[string]string) error {
	if action != "cancel-unattempted-approval" && action != "finalize-positive-result" || recovery.Schema != "syswarden-native-repair-recovery/v1" || recovery.ExecutionSHA256 != digest || recovery.Purpose != nativeRepairDebtRecoveryPurpose || recovery.Action != action || !recovery.ActivationAuthorityUnchanged || recovery.Registration != plan.Registration || !reflect.DeepEqual(recovery.Observation, observation) {
		return errors.New("native repair recovery has a foreign action, state or activation claim")
	}
	if err := attestNativeRepairDebtObservation(plan.Source.Observation, recovery.Observation, plan.Source.Mode, action == "finalize-positive-result"); err != nil {
		return err
	}
	names := nativeRepairDebtRecoveryEvidence(action, nativeRepairDebtPhases(plan.Source.DEBRemovalPolicy != ""))
	if len(recovery.Evidence) != len(names) {
		return errors.New("native repair recovery evidence set is incomplete or foreign")
	}
	for _, name := range names {
		if !nativeDebtHex(records[name]) || recovery.Evidence[name] != records[name] {
			return errors.New("native repair recovery evidence differs from the original execution")
		}
	}
	return nil
}

func inspectNativeRepairCancelledDebtRecords(ctx context.Context, root *os.Root, digest string, plan nativeRepairDebtExecution, uid, gid uint32) error {
	if ctx == nil || root == nil || !nativeDebtHex(digest) {
		return errors.New("native repair cancellation inspection is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	expected := []string{"execution-plan.json", "execution-approval.json", "recovery-approval.json", "recovery-closed.json"}
	slices.Sort(expected)
	names, err := nativeRepairDebtInventory(root)
	if err != nil || !slices.Equal(names, expected) {
		return errors.New("native repair cancellation contains possible native or helper effects")
	}
	records := map[string]string{}
	captured := map[string][]byte{}
	for _, name := range expected {
		raw, err := nativeDebtRead(root, name, uid, gid)
		if err != nil {
			return err
		}
		captured[name] = raw
		records[name] = nativeDebtDigest(raw)
	}
	if records["execution-plan.json"] != digest {
		return errors.New("native repair canceled execution identity differs")
	}
	var approval nativeRepairDebtApproval
	if err := nativeDebtJSON(captured["execution-approval.json"], &approval); err != nil {
		return err
	}
	if approval != (nativeRepairDebtApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairDebtPurpose}) {
		return errors.New("native repair cancellation lacks its original exact approval")
	}
	var recovery nativeRepairDebtRecovery
	if err := nativeDebtJSON(captured["recovery-approval.json"], &recovery); err != nil {
		return err
	}
	if err := validateNativeRepairDebtRecovery(recovery, digest, plan, "cancel-unattempted-approval", plan.Source.Observation, records); err != nil {
		return err
	}
	var closed nativeRepairDebtCancelled
	if err := nativeDebtJSON(captured["recovery-closed.json"], &closed); err != nil {
		return err
	}
	if closed != (nativeRepairDebtCancelled{"syswarden-native-repair-cancelled/v1", digest, records["recovery-approval.json"], true}) {
		return errors.New("native repair cancellation lacks its exact independently approved closure")
	}
	for name, before := range captured {
		after, err := nativeDebtRead(root, name, uid, gid)
		if err != nil || !bytes.Equal(before, after) {
			return errors.New("native repair cancellation witness changed during inspection")
		}
	}
	confirmed, err := nativeRepairDebtInventory(root)
	if err != nil || !slices.Equal(names, confirmed) {
		return errors.New("native repair cancellation inventory changed")
	}
	return ctx.Err()
}
