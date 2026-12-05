//go:build linux

package system

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Called only inside the existing disposable, OS-thread-pinned child fixture.
func apkRemovalHookLifetimeHelper(t *testing.T, mode string, parent apkNativeProcess) {
	t.Helper()
	// Remove the fixture launcher's inherited protection. The component under
	// test must establish its own protection on the current locked OS thread.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	self, err := observeAPKNativeProcess(t.Context(), os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if mode == "hook-refusals" {
		for name, alter := range map[string]func(*apkNativeProcess){
			"pid":      func(p *apkNativeProcess) { p.PID++ },
			"start":    func(p *apkNativeProcess) { p.Start++ },
			"ancestor": func(p *apkNativeProcess) { p.ParentPID++ },
			"inode":    func(p *apkNativeProcess) { p.Executable.Identity.Inode++ },
			"digest":   func(p *apkNativeProcess) { p.Executable.SHA256 = strings.Repeat("0", 64) },
		} {
			t.Run(name, func(t *testing.T) {
				changed := parent
				alter(&changed)
				if err := bindAPKRemovalHookParent(t.Context(), changed, self.Executable); err == nil {
					t.Fatal("altered native parent accepted")
				}
			})
		}
		for name, alter := range map[string]func(*nativeActivationRuntimeFile){
			"helper-inode":   func(p *nativeActivationRuntimeFile) { p.Identity.Inode++ },
			"helper-owner":   func(p *nativeActivationRuntimeFile) { p.Identity.UID++ },
			"helper-digest":  func(p *nativeActivationRuntimeFile) { p.SHA256 = strings.Repeat("0", 64) },
			"helper-missing": func(p *nativeActivationRuntimeFile) { *p = nativeActivationRuntimeFile{} },
		} {
			t.Run(name, func(t *testing.T) {
				changed := self.Executable
				alter(&changed)
				if err := bindAPKRemovalHookParent(t.Context(), parent, changed); err == nil {
					t.Fatal("altered retained helper accepted")
				}
			})
		}
		if err := bindAPKRemovalHookParent(nil, parent, self.Executable); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
			t.Fatal("nil context accepted")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := bindAPKRemovalHookParent(ctx, parent, self.Executable); err == nil {
			t.Fatal("canceled context accepted")
		}
		return
	}
	if mode != "hook-waiting" {
		t.Fatal("unknown hook fixture mode")
	}
	if err := bindAPKRemovalHookParent(t.Context(), parent, self.Executable); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, "READY", os.Getpid())
	for {
		time.Sleep(time.Second)
	}
}

func TestAPKRemovalHookParentDeathAndBinding(t *testing.T) {
	for _, mode := range []string{"harness:hook-waiting", "hook-refusals"} {
		t.Run(mode, func(t *testing.T) {
			command := apkRemovalChildCommand(t, mode)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			command.Stdout, command.Stderr = os.Stdout, os.Stderr
			// Reuse the established bounded process-group runner. The nested
			// death fixture adopts and reaps its original native child itself.
			if err := runQualificationProcessGroupWith(ctx, command, signalQualificationProcessGroup); err != nil {
				t.Fatal(err)
			}
		})
	}
}
