//go:build linux

package system

import (
	"context"
	"os"
	"reflect"
	"syscall"
	"testing"
)

func TestAPKRemovalHooksRequireExactFirstGate(t *testing.T) {
	for _, kind := range []string{"valid-gate", "valid-recovery", "earlier-unknown", "later-unknown", "hidden-unknown", "library-shadow", "changed-gate-bytes", "changed-gate-inode", "missing-gate", "symlink-gate", "wrong-mode", "missing-binding", "wrong-binding-path", "absent-binding", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host := apkHookInventoryFixture(t)
			root, err := os.OpenRoot(host)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			write := func(name, data string) {
				t.Helper()
				if err := root.WriteFile(name, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				if err := root.Chmod(name, 0755); err != nil { // #nosec G302 -- Private inert hook fixture must model the exact native executable mode.
					t.Fatal(err)
				}
			}
			name := apkTransitionGateDirectory + "/" + apkRemovalGateName
			write(name, "#!/bin/sh\n# Inert removal gate fixture.\nexit 1\n")
			gate, err := readAPKNativeHook(root, name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := captureAPKNativeHooks(t.Context(), host); err == nil {
				t.Fatal("ordinary capture adopted an unauthorized removal gate")
			}
			if _, err := captureAPKNativeHooksWithGate(t.Context(), host, &gate); err == nil {
				t.Fatal("transition gate authority adopted a removal gate")
			}
			binding := &gate
			ctx := t.Context()
			switch kind {
			case "valid-recovery":
				write(apkTransitionGateDirectory+"/syswarden-recovery", apkRecoveryHookSource)
			case "earlier-unknown":
				write(apkTransitionGateDirectory+"/00-administrator", "#!/bin/sh\nexit 0\n")
			case "later-unknown":
				write(apkTransitionGateDirectory+"/zz-administrator", "#!/bin/sh\nexit 0\n")
			case "hidden-unknown":
				write(apkTransitionGateDirectory+"/.administrator", "#!/bin/sh\nexit 0\n")
			case "library-shadow":
				if err := root.Mkdir("lib/apk/commit_hooks.d", 0700); err != nil {
					t.Fatal(err)
				}
				write("lib/apk/commit_hooks.d/"+apkRemovalGateName, "#!/bin/sh\nexit 0\n")
			case "changed-gate-bytes":
				write(name, "#!/bin/sh\nexit 0\n")
			case "changed-gate-inode":
				gate.Identity.Inode++
			case "missing-gate":
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
			case "symlink-gate":
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("missing", name); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode":
				if err := root.Chmod(name, 0700); err != nil { // #nosec G302 -- [0700] Set the gate to 0700 to test rejection of a departure from native 0755.
					t.Fatal(err)
				}
			case "missing-binding":
				binding = nil
			case "wrong-binding-path":
				gate.Path = apkRemovalGateName
			case "absent-binding":
				gate.Absent = true
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			before, beforeErr := root.Lstat(name)
			proposal, err := captureAPKRemovalHooks(ctx, host, binding)
			valid := kind == "valid-gate" || kind == "valid-recovery"
			if (err == nil) != valid {
				t.Fatalf("unexpected gate inventory verdict: %v", err)
			}
			if valid {
				found := false
				for _, entry := range proposal.Entries {
					if entry.Path == name {
						found = reflect.DeepEqual(entry, gate)
					}
				}
				if !found {
					t.Fatal("exact retained gate was omitted")
				}
			}
			after, afterErr := root.Lstat(name)
			if (beforeErr == nil) != (afterErr == nil) || (beforeErr == nil && apkTransitionStat(before.Sys().(*syscall.Stat_t)) != apkTransitionStat(after.Sys().(*syscall.Stat_t))) {
				t.Fatal("read-only inventory changed the gate")
			}
		})
	}
}
