//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const historicalLoggingSocket = "/run/syswarden.sock"

// PreflightHistoricalDEBLoggingSocket checks the first candidate activation.
// The published 4.10.4 Core closes its datagram listener at shutdown but leaves
// the filesystem node. Neither a closed package transaction nor the socket
// name authorizes removal of that node.
func PreflightHistoricalDEBLoggingSocket(ctx context.Context, candidateCore string, checkCandidate bool) (result error) {
	if ctx == nil || !validSHA256(candidateCore) {
		return errors.New("historical logging socket preflight requires the candidate Core digest and a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(historicalLoggingSocket); errors.Is(err, os.ErrNotExist) {
		return attestRuntimeSocketAbsentAt(historicalLoggingSocket, 0, 0)
	} else if err != nil {
		return err
	}
	root, err := openNativeUpdateRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	names, err := root.file.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 4096 {
		return errors.Join(errors.New("native update inventory is unreadable or excessive during logging socket preflight"), err)
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		digest, execution := strings.CutPrefix(name, "execution-")
		if !execution || !validSHA256(digest) {
			continue
		}
		if err := checkHistoricalDEBLoggingExecution(ctx, digest, candidateCore, checkCandidate); err != nil {
			return err
		}
	}
	return attestRetainedDirectoryParent(nativeUpdateRoot, root, false)
}

func checkHistoricalDEBLoggingExecution(ctx context.Context, digest, candidateCore string, checkCandidate bool) (result error) {
	path := filepath.Join(nativeUpdateRoot, "execution-"+digest)
	d, err := openNativeUpdateDirectory(path)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, attestRetainedDirectoryParent(path, d, false), closeAPKExecutionDirectory(d))
	}()
	// A reviewed proposal alone never establishes an upgraded predecessor.
	if _, err := d.root.Lstat("terminal-closed.json"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var execution nativeUpdateExecution
	raw, err := nativeUpdateRead(d, "execution-plan.json", &execution)
	if err != nil || apkTransitionDigest(raw) != digest {
		return errors.Join(errors.New("closed native update execution changed during logging socket preflight"), err)
	}
	if execution.Format != packageFormatDEB || execution.PackageName != "syswarden" || execution.Mode != "active" || execution.SourceContract != "historical-4.10.4-deb-noop-upgrade-v1" {
		return nil
	}
	relevant, err := historicalLoggingCandidate(execution.PreparationSHA256, candidateCore)
	if err != nil || !relevant {
		return err
	}
	origin, preparation, plan, checked, err := loadNativeUpdateExecution(ctx, digest)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(preparation), closeAPKExecutionDirectory(origin))
	}()
	if !matchesHistoricalLoggingCandidate(plan, candidateCore) {
		return errors.New("authenticated historical logging socket candidate changed")
	}
	if _, err := inspectNativeRepairClosedOrigin(ctx, origin, digest, checked); err != nil {
		return err
	}
	if checkCandidate {
		owned, err := currentCandidateLoggingSocket(ctx, candidateCore)
		if err != nil {
			return fmt.Errorf("verify the current candidate logging endpoint before activation: %w", err)
		}
		if owned {
			return nil
		}
	}
	return requireHistoricalLoggingSocketAbsent(historicalLoggingSocket)
}

// Skip past candidates by their digest-bound preparation before opening their
// retained archives. Only the matching candidate needs full origin validation.
func historicalLoggingCandidate(digest, coreSHA256 string) (_ bool, result error) {
	if !validSHA256(digest) {
		return false, errors.New("invalid historical logging socket preparation digest")
	}
	path := filepath.Join(nativeUpdateRoot, "preparation-"+digest)
	d, err := openNativeUpdateDirectory(path)
	if err != nil {
		return false, err
	}
	defer func() {
		result = errors.Join(result, attestRetainedDirectoryParent(path, d, false), closeAPKExecutionDirectory(d))
	}()
	var plan nativeUpdatePreparation
	raw, err := nativeUpdateRead(d, "plan.json", &plan)
	if err != nil || apkTransitionDigest(raw) != digest {
		return false, errors.Join(errors.New("historical logging socket preparation changed"), err)
	}
	return matchesHistoricalLoggingCandidate(&plan, coreSHA256), nil
}

func matchesHistoricalLoggingCandidate(plan *nativeUpdatePreparation, coreSHA256 string) bool {
	core, ok := nativeUpdateArchiveMember(plan.Candidate.Archive, nativeActivationCorePath)
	return plan.Mode == "active" && nativeUpdateHistoricalDEBRelations(plan) && ok && core.Kind == "file" && core.SHA256 == coreSHA256
}

func requireHistoricalLoggingSocketAbsent(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("first logging bridge activation after the active 4.10.4 Debian upgrade requires %s to be absent: the historical Core closes its listener without removing the socket node. Preserve the endpoint and running protection. Plan a separately approved cold restart and review activation again after verifying the endpoint is absent", path)
}
