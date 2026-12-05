//go:build linux

package config

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const nativeRepairDebtRoot = "/var/backups/syswarden-native-repairs-v1"

func nativeRepairDebtRootInventory(root *os.Root) ([]string, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := directory.Readdirnames(4097)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 4096 {
		return nil, errors.New("native repair root inventory is unreadable or excessive")
	}
	slices.Sort(names)
	return names, nil
}

func nativeRepairDebtPreparationExecution(plan nativeRepairDebtPreparation, digest string) (nativeRepairDebtExecution, error) {
	var empty nativeRepairDebtExecution
	schema, err := DEBRepairExecutionSchemaFor(plan.Schema, plan.Source.DEBRemovalPolicy)
	if err != nil {
		return empty, err
	}
	if plan.Operation != nativeRepairDebtOperation || !plan.ActivationAuthorityUnchanged || plan.PreparedAtUnix <= 0 || plan.ExpiresAtUnix <= plan.PreparedAtUnix || plan.ExpiresAtUnix-plan.PreparedAtUnix != 3600 {
		return empty, errors.New("native repair preparation contract or review lifetime is invalid")
	}
	// This is the repair wire shape used only for common data validation and exact
	// preparation/execution equality. It is never update or mutation authority.
	execution := nativeRepairDebtExecution{Schema: schema, Operation: nativeRepairDebtOperation, PreparationSHA256: digest, Source: plan.Source, Registration: plan.Registration, NativeManager: plan.NativeManager, ActivationAuthorityUnchanged: true}
	if err := validateNativeRepairDebtExecution(execution); err != nil {
		return empty, err
	}
	return execution, nil
}

func readNativeRepairDebtPreparation(ctx context.Context, repairRoot, digest string, uid, gid uint32, partialGate string) (_ nativeRepairDebtExecution, result error) {
	var empty nativeRepairDebtExecution
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	path := filepath.Join(repairRoot, "preparation-"+digest)
	child, before, err := nativeDebtDirectory(path, uid, gid)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, child.Close()) }()
	names, err := nativeRepairDebtInventory(child)
	if err != nil || !slices.Equal(names, []string{"plan.json"}) {
		return empty, errors.New("native repair preparation contains unknown custody")
	}
	raw, err := nativeDebtRead(child, "plan.json", uid, gid)
	if err != nil || nativeDebtDigest(raw) != digest {
		return empty, errors.New("native repair preparation record differs from its retained identity")
	}
	var plan nativeRepairDebtPreparation
	if err := nativeDebtJSON(raw, &plan); err != nil {
		return empty, err
	}
	execution, err := nativeRepairDebtPreparationExecution(plan, digest)
	if err != nil {
		return empty, err
	}
	if plan.Source.Schema == nativeRepairDebtSourceV2 || plan.Source.DEBRemovalPolicy != "" {
		updateRoot := filepath.Join(filepath.Dir(repairRoot), filepath.Base(nativeUpdateDebtRoot))
		if err := verifyNativeRepairDebtOrigin(ctx, updateRoot, plan.Source, uid, gid, partialGate); err != nil {
			return empty, err
		}
	}
	confirmed, err := nativeRepairDebtInventory(child)
	held, heldErr := child.Stat(".")
	named, namedErr := os.Lstat(path)
	if err != nil || heldErr != nil || namedErr != nil || !slices.Equal(names, confirmed) || !nativeDebtSameStat(before, held) || !nativeDebtSameStat(before, named) {
		return empty, errors.New("native repair preparation custody changed during inspection")
	}
	return execution, ctx.Err()
}

// A precisely bound preparation or unarmed review has no package effects.
// Every effect-bearing record requires the distinct positive terminal or
// exact unattempted cancellation consumer. Unknown and partial state blocks.
func verifyNativeRepairDebtAt(ctx context.Context, path string, uid, gid uint32) (result error) {
	return verifyNativeRepairDebtExceptExecutionAt(ctx, path, uid, gid, "", "")
}

func verifyNativeRepairDebtExceptExecutionAt(ctx context.Context, path string, uid, gid uint32, recovering, partialGate string) (result error) {
	if partialGate != "" && (partialGate != recovering || !nativeDebtHex(partialGate)) {
		return errors.New("partial repair dispatcher differs from the selected recovery")
	}
	if ctx == nil {
		return errors.New("native repair exclusion requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, before, err := nativeDebtDirectory(path, uid, gid)
	if errors.Is(err, os.ErrNotExist) {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	names, err := nativeRepairDebtRootInventory(root)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch {
		case strings.HasPrefix(name, "preparation-") && nativeDebtHex(strings.TrimPrefix(name, "preparation-")):
			if _, err := readNativeRepairDebtPreparation(ctx, path, strings.TrimPrefix(name, "preparation-"), uid, gid, partialGate); err != nil {
				return err
			}
		case strings.HasPrefix(name, "execution-") && nativeDebtHex(strings.TrimPrefix(name, "execution-")):
			if err := inspectNativeRepairExecutionDebt(ctx, path, name, uid, gid, name == "execution-"+recovering, partialGate); err != nil {
				return err
			}
		default:
			return errors.New("native repair retains unknown or pending custody; preserve it for explicit recovery")
		}
	}
	confirmed, err := nativeRepairDebtRootInventory(root)
	held, heldErr := root.Stat(".")
	named, namedErr := os.Lstat(path)
	if err != nil || heldErr != nil || namedErr != nil || !slices.Equal(names, confirmed) || !nativeDebtSameStat(before, held) || !nativeDebtSameStat(before, named) {
		return errors.New("native repair root custody changed during inspection")
	}
	return ctx.Err()
}

func inspectNativeRepairExecutionDebt(ctx context.Context, path, name string, uid, gid uint32, recovering bool, partialGate string) (result error) {
	childPath := filepath.Join(path, name)
	child, before, err := nativeDebtDirectory(childPath, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, child.Close()) }()
	names, err := nativeRepairDebtInventory(child)
	if err != nil {
		return err
	}
	raw, err := nativeDebtRead(child, "execution-plan.json", uid, gid)
	digest := strings.TrimPrefix(name, "execution-")
	if err != nil || nativeDebtDigest(raw) != digest {
		return errors.New("native repair execution record differs from its retained identity")
	}
	var execution nativeRepairDebtExecution
	if err := nativeDebtJSON(raw, &execution); err != nil {
		return err
	}
	if err := validateNativeRepairDebtExecution(execution); err != nil {
		return err
	}
	expected, err := readNativeRepairDebtPreparation(ctx, path, execution.PreparationSHA256, uid, gid, partialGate)
	if err != nil {
		return err
	}
	expectedRaw, err := json.Marshal(expected)
	if err != nil || string(raw) != string(append(expectedRaw, '\n')) {
		return errors.New("native repair execution differs from its exact preparation")
	}
	if !recovering && !slices.Equal(names, []string{"execution-plan.json"}) {
		if slices.Contains(names, "recovery-closed.json") {
			if err := inspectNativeRepairCancelledDebtRecords(ctx, child, digest, execution, uid, gid); err != nil {
				return err
			}
		} else if err := inspectNativeRepairPositiveDebtRecords(ctx, child, digest, uid, gid); err != nil {
			return err
		}
	}
	confirmed, err := nativeRepairDebtInventory(child)
	held, heldErr := child.Stat(".")
	named, namedErr := os.Lstat(childPath)
	if err != nil || heldErr != nil || namedErr != nil || !slices.Equal(names, confirmed) || !nativeDebtSameStat(before, held) || !nativeDebtSameStat(before, named) {
		return errors.New("native repair execution custody changed during inspection")
	}
	return ctx.Err()
}
