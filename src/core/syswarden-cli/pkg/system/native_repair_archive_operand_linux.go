//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func validNativeRepairArchiveDescriptor(fd int) bool {
	return fd >= 3 && fd <= 1<<31-1
}

// This syntactic predicate permits read-only classification of a proc link.
// It cannot select the repair protocol or authorize a package transaction.
func nativeRepairCoordinatorDescriptor(name string, pid int) bool {
	if pid <= 1 {
		return false
	}
	prefix := fmt.Sprintf("/proc/%d/fd/", pid)
	number, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	fd, err := strconv.Atoi(number)
	return err == nil && validNativeRepairArchiveDescriptor(fd) && strconv.Itoa(fd) == number
}

func nativeRepairArchiveOperand(execution nativeRepairExecution, armed nativeRepairArmed) (string, error) {
	switch execution.Schema {
	case nativeRepairExecutionSchema:
		if armed.ArchiveDescriptor == 0 {
			return nativeRepairOriginalArchivePath(execution.Source), nil
		}
	case nativeRepairReceiptExecutionSchema:
		if armed.Coordinator.PID > 1 && validNativeRepairArchiveDescriptor(armed.ArchiveDescriptor) {
			return fmt.Sprintf("/proc/%d/fd/%d", armed.Coordinator.PID, armed.ArchiveDescriptor), nil
		}
	}
	return "", errors.New("native repair archive descriptor differs from the execution schema")
}

func verifyNativeRepairAdmissionArchive(ctx context.Context, execution nativeRepairExecution, armed nativeRepairArmed, arguments []string, selected string) (result error) {
	operand, err := nativeRepairArchiveOperand(execution, armed)
	if err != nil {
		return err
	}
	if selected != operand || len(arguments) != 3 || arguments[1] != "--install" || arguments[2] != operand {
		return errors.New("native repair archive invocation differs from its armed transaction")
	}
	if execution.Schema == nativeRepairExecutionSchema {
		return nil
	}
	if arguments[0] != "/usr/bin/dpkg" {
		return errors.New("sealed native repair requires the exact manager invocation")
	}
	f, err := os.OpenFile(operand, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- Numeric proc path is built from the independently authenticated coordinator and its armed descriptor.
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	return verifyDEBInstallSnapshot(ctx, f, execution.Source.Origin.Artifact.Artifact)
}
