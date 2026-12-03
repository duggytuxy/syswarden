//go:build linux

package system

import (
	"context"
	"errors"
	"testing"
)

type nativeRPMDiagnosticExitCode int

func (e nativeRPMDiagnosticExitCode) Error() string { return "diagnostic child exit" }
func (e nativeRPMDiagnosticExitCode) ExitCode() int { return int(e) }

func TestNativeRPMQueryFailureHidesExitAuthorityPreservesCancellation(t *testing.T) {
	for _, reason := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(reason.Error(), func(t *testing.T) {
			failure := &nativeRPMQueryHelperFailure{Stage: "helper-process", ExitCode: 7, cause: errors.Join(nativeRPMDiagnosticExitCode(7), reason)}
			var exit interface{ ExitCode() int }
			if errors.As(failure, &exit) {
				t.Fatal("joined supervision failure exposed native exit authority")
			}
			if !errors.Is(failure, reason) || failure.ExitCode != 7 {
				t.Fatal("cancellation classification or raw diagnostic exit was lost")
			}
		})
	}
}
