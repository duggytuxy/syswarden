package main

import (
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wazuhagent"
	"testing"
)

func TestInternalNativeHelpersRejectMalformedInvocation(t *testing.T) {
	for _, helper := range []string{"internal-native-removal-seal", "internal-native-removal-finish", wazuhagent.GuardArgument} {
		if handled, err := runNativeHelper([]string{helper, "--help"}); !handled || err == nil {
			t.Fatalf("native helper accepted extra arguments: %s", helper)
		}
	}
	for _, helper := range []string{system.NativeRPMQueryHelperArgument, system.NativeRPMTransactionGuardArgument} {
		for _, arguments := range [][]string{{helper}, {helper, "first", "second"}} {
			if handled, err := runNativeHelper(arguments); !handled || err == nil {
				t.Fatalf("malformed internal invocation reached ordinary dispatch: %v, %v", arguments, err)
			}
		}
	}
	// An invalid digest cannot reach the guard's filesystem or native execution
	// operations, even when the executable is invoked directly by an administrator.
	for _, digest := range []string{"", "not-an-execution-digest"} {
		if handled, err := runNativeHelper([]string{system.NativeRPMTransactionGuardArgument, digest}); !handled || err == nil {
			t.Fatal("guard accepted missing execution authority", err)
		}
	}
}

func TestOrdinaryCommandsRemainOutsideNativeHelperDispatch(t *testing.T) {
	for _, arguments := range [][]string{nil, {"version"}, {"update", "--help"}, {"uninstall", "--help"}, {"__unknown-helper"}} {
		if handled, err := runNativeHelper(arguments); handled || err != nil {
			t.Fatalf("ordinary command was intercepted: %v, %v", arguments, err)
		}
	}
}
