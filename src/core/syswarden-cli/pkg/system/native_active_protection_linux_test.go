//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func apkActiveTestProtection(core nativeActivationRuntimeFile) *nativeActiveProtection {
	return &nativeActiveProtection{Schema: nativeActiveProtectionSchema, HostSHA256: strings.Repeat("a", 64), Core: apkNativeProcess{PID: 77, ParentPID: 1, Start: 42, Executable: core}}
}

func activeProtectionFixture() *nativeActiveProtection {
	return apkActiveTestProtection(nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFREG | 0755, Links: 1, Size: 12, ChangedSec: 1, ModifiedSec: 1}, SHA256: strings.Repeat("b", 64)})
}

func TestActiveNativeProtectionAllowsOnlyExactOriginalDaemonUnlink(t *testing.T) {
	for _, mutation := range []string{"unchanged", "unlink", "same-linked-ctime", "pid", "parent", "start", "inode", "bytes", "mode", "owner", "mtime", "host", "linked", "missing", "schema"} {
		t.Run(mutation, func(t *testing.T) {
			original := activeProtectionFixture()
			current := *original
			switch mutation {
			case "unlink":
				current.Core.Executable.Identity.Links = 0
				current.Core.Executable.Identity.ChangedSec++
			case "same-linked-ctime":
				current.Core.Executable.Identity.ChangedSec++
			case "pid":
				current.Core.PID++
			case "parent":
				current.Core.ParentPID++
			case "start":
				current.Core.Start++
			case "inode":
				current.Core.Executable.Identity.Inode++
			case "bytes":
				current.Core.Executable.SHA256 = strings.Repeat("c", 64)
			case "mode":
				current.Core.Executable.Identity.Mode = syscall.S_IFREG | 0777
			case "owner":
				current.Core.Executable.Identity.UID++
			case "mtime":
				current.Core.Executable.Identity.ModifiedSec++
			case "host":
				current.HostSHA256 = strings.Repeat("c", 64)
			case "linked":
				current.Core.Executable.Identity.Links = 2
			case "missing":
				current.Core.Start = 0
			case "schema":
				current.Schema = "unknown"
			}
			if err := attestNativeActiveProtection(original, &current, true); (err == nil) != (mutation == "unchanged" || mutation == "unlink") {
				t.Fatal("unexpected after-state acceptance", err)
			}
			if err := attestNativeActiveProtection(original, &current, false); (err == nil) != (mutation == "unchanged") {
				t.Fatal("before-state accepted replacement delta", err)
			}
		})
	}
}

func TestActiveNativeProtectionCaptureRequiresStableIndependentResult(t *testing.T) {
	for _, mutation := range []string{"none", "core", "host", "nil", "error", "cancel"} {
		t.Run(mutation, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			_, err := stableNativeActiveProtection(ctx, func(context.Context) (*nativeActiveProtection, error) {
				calls++
				value := activeProtectionFixture()
				if calls == 2 {
					switch mutation {
					case "core":
						value.Core.Start++
					case "host":
						value.HostSHA256 = strings.Repeat("c", 64)
					case "nil":
						return nil, nil
					case "error":
						return nil, errors.New("observer failed")
					case "cancel":
						cancel()
					}
				}
				return value, nil
			})
			if (err == nil) != (mutation == "none") {
				t.Fatal("unstable capture accepted", err)
			}
		})
	}
}

func TestActiveProtectionInventoriesAdministratorBytesWithoutExecuting(t *testing.T) {
	host, _, _ := activationOpenRCFixture(t)
	nativeOpenRCWrite(t, host, "etc/cron.d/administrator", "* * * * * root /custom/job\n", 0644)
	nativeOpenRCLink(t, host, "etc/cron.d/administrator-link", "../../private-job")
	capture := func() string {
		root, err := os.OpenRoot(host.root)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		reader := &nativeOpenRCRead{host: host, root: root, proofs: make(map[string]nativeOpenRCProof)}
		remaining := nativeOpenRCInventoryLimit
		if err := captureNativeActiveTree(t.Context(), reader, "etc/cron.d", 0, &remaining); err != nil {
			t.Fatal(err)
		}
		digest, err := activationOpenRCProofDigest(reader.proofs)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := capture()
	nativeOpenRCWrite(t, host, "etc/cron.d/administrator", "* * * * * root /custom/changed\n", 0644)
	if capture() == before {
		t.Fatal("administrator byte change lost")
	}
	before = capture()
	if err := os.Remove(filepath.Join(host.root, "etc/cron.d/administrator-link")); err != nil {
		t.Fatal(err)
	}
	nativeOpenRCLink(t, host, "etc/cron.d/administrator-link", "../../different-job")
	if capture() == before {
		t.Fatal("administrator target change lost")
	}
	if _, err := os.Stat(filepath.Join(host.root, "custom")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("schedule contents executed")
	}
}
