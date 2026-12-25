package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syswarden-cli/cmd"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wazuhagent"
	"time"
)

func main() {
	if handled, err := runNativeHelper(os.Args[1:]); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := prepareScheduledPath(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cmd.Execute()
}

// Internal helpers require their own retained process and descriptor authority.
// Malformed helper invocations must never fall through to ordinary CLI dispatch.
func runNativeHelper(arguments []string) (bool, error) {
	if len(arguments) == 0 {
		return false, nil
	}
	switch arguments[0] {
	case wazuhagent.GuardArgument:
		if len(arguments) != 1 {
			return true, errors.New("Wazuh installation guard accepts no arguments")
		}
		return true, wazuhagent.RunGuard()
	case "internal-native-removal-seal", "internal-native-removal-finish":
		if len(arguments) != 1 {
			return true, errors.New("the Debian removal helper accepts no arguments")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if arguments[0] == "internal-native-removal-seal" {
			return true, system.SealNativeDEBRemoval(ctx)
		}
		return true, system.FinishNativeDEBRemoval(ctx)
	case system.NativeRPMQueryHelperArgument:
		if len(arguments) != 2 {
			return true, errors.New("native RPM query requires one retained scratch path")
		}
		return true, system.RunNativeRPMQueryHelper(arguments[1])
	case system.NativeRPMTransactionGuardArgument:
		if len(arguments) != 2 {
			return true, errors.New("native RPM guard requires one approved execution digest")
		}
		return true, system.RunNativeRPMTransactionGuard(arguments[1])
	default:
		return false, nil
	}
}

// Apply a fixed system search path before either scheduled command resolves
// external tools. Internal descriptor helpers have already been dispatched.
func prepareScheduledPath(args []string) error {
	if (len(args) == 1 && args[0] == "update-feeds") ||
		(len(args) == 2 && args[0] == "reload" && args[1] == "--no-restart") {
		return os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return nil
}
