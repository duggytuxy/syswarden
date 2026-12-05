//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type apkRemovalConsumerFixture struct {
	scanner firewallRemovalProcessScanner
	images  apkRemovalConsumerImages
	outside string
}

func writeAPKRemovalConsumerStat(t *testing.T, root, pid string, start uint64, state string, flags uint64) {
	t.Helper()
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0], fields[1], fields[6], fields[19] = state, "1", strconv.FormatUint(flags, 10), strconv.FormatUint(start, 10)
	raw := pid + " (fixture with ) name) " + strings.Join(fields, " ") + "\n"
	if err := os.WriteFile(filepath.Join(root, pid, "stat"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f apkRemovalConsumerFixture) process(t *testing.T, pid, image string, args ...string) {
	t.Helper()
	writeFirewallRemovalProcessFixture(t, f.scanner.procRoot, pid, image, append([]string{image}, args...), true)
	writeAPKRemovalConsumerStat(t, f.scanner.procRoot, pid, 100, "S", 0)
}

func apkRemovalConsumerFixtureImage(t *testing.T, host, path string) nativeActivationRuntimeFile {
	t.Helper()
	file, err := os.OpenInRoot(host, systemFixtureRelative(t, host, path))
	if err != nil {
		t.Fatal(err)
	}
	image, readErr := historicalNativeFile(file)
	if err := errors.Join(readErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	return image
}

func newAPKRemovalConsumerFixture(t *testing.T) apkRemovalConsumerFixture {
	t.Helper()
	host := t.TempDir()
	proc := filepath.Join(host, "proc")
	if err := os.Mkdir(proc, 0700); err != nil {
		t.Fatal(err)
	}
	f := apkRemovalConsumerFixture{scanner: newFirewallRemovalProcessScannerForTest(t, proc, filepath.Join(host, "syswarden-cli"), 100, "202"), outside: filepath.Join(host, "outside-helper")}
	for _, path := range []string{f.scanner.cliPath, f.scanner.tuiPath, f.scanner.corePath, f.outside} {
		if err := os.WriteFile(path, []byte("inert source fixture: "+filepath.Base(path)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.images = apkRemovalConsumerImages{apkRemovalConsumerFixtureImage(t, host, f.scanner.cliPath), apkRemovalConsumerFixtureImage(t, host, f.scanner.tuiPath), apkRemovalConsumerFixtureImage(t, host, f.scanner.corePath)}
	f.process(t, "100", f.outside)
	return f
}

func TestAPKRemovalConsumerScanRejectsEveryProductReaderAndUID(t *testing.T) {
	for _, role := range []string{"CLI", "TUI", "Core"} {
		for _, kind := range []string{"current-root", "current-nonroot", "deleted-root", "deleted-nonroot", "self"} {
			t.Run(role+"/"+kind, func(t *testing.T) {
				f := newAPKRemovalConsumerFixture(t)
				path := map[string]string{"CLI": f.scanner.cliPath, "TUI": f.scanner.tuiPath, "Core": f.scanner.corePath}[role]
				image, pid := path, "201"
				if strings.HasSuffix(kind, "nonroot") {
					pid = "202"
				}
				if strings.HasPrefix(kind, "deleted") {
					// Synthetic procfs retains a distinct old inode and reports the
					// exact deleted original path, never the current installed inode.
					image = path + " (deleted)"
					if err := os.WriteFile(image, []byte("different retired source"), 0600); err != nil {
						t.Fatal(err)
					}
					old, _ := os.Stat(image)
					current, _ := os.Stat(path)
					if os.SameFile(old, current) {
						t.Fatal("deleted fixture accidentally uses the current inode")
					}
				}
				if kind == "self" {
					pid = "100"
					if err := os.RemoveAll(filepath.Join(f.scanner.procRoot, pid)); err != nil {
						t.Fatal(err)
					}
				}
				f.process(t, pid, image, "ha-fence", "manifest", "verify")
				// A mutable or missing argv cannot exempt an installed consumer.
				if err := os.Remove(filepath.Join(f.scanner.procRoot, pid, "cmdline")); err != nil {
					t.Fatal(err)
				}
				err := f.scanner.scanRemovalConsumers(t.Context(), f.images)
				if err == nil || !strings.Contains(err.Error(), role+" consumer remains active") || !strings.Contains(err.Error(), "process "+pid) {
					t.Fatal("exact installed/deleted consumer was not rejected", err)
				}
				if pid == "202" && !strings.Contains(err.Error(), "UID 1000") {
					t.Fatal("non-root consumer did not reach all-user classification", err)
				}
			})
		}
	}
}

func TestAPKRemovalConsumerScanPreservesExistingReaderBehavior(t *testing.T) {
	f := newAPKRemovalConsumerFixture(t)
	f.process(t, "202", f.scanner.cliPath, "list")
	if err := f.scanner.scan(); err != nil {
		t.Fatal("existing read-only/non-root scan behavior changed", err)
	}
	if err := f.scanner.scanRemovalConsumers(t.Context(), f.images); err == nil {
		t.Fatal("strict removal scan accepted the same installed reader")
	}
	if err := f.scanner.scan(); err != nil {
		t.Fatal("strict scan mutated the existing scanner policy", err)
	}
}

func TestAPKRemovalConsumerScanAcceptsOnlyStableIndependentImages(t *testing.T) {
	f := newAPKRemovalConsumerFixture(t)
	lookalike := f.scanner.cliPath + "-helper (deleted)"
	if err := os.WriteFile(lookalike, []byte("unrelated administrator image"), 0600); err != nil {
		t.Fatal(err)
	}
	f.process(t, "202", lookalike, "reload")
	for _, row := range []struct {
		pid, state string
		flags      uint64
	}{{"301", "S", 0x00200000}, {"302", "Z", 0}} {
		f.process(t, row.pid, f.outside)
		if err := os.Remove(filepath.Join(f.scanner.procRoot, row.pid, "exe")); err != nil {
			t.Fatal(err)
		}
		writeAPKRemovalConsumerStat(t, f.scanner.procRoot, row.pid, 200, row.state, row.flags)
	}
	if err := f.scanner.scanRemovalConsumers(t.Context(), f.images); err != nil {
		t.Fatal("stable external helper, lookalike or kernel/terminal process rejected", err)
	}
}

func TestAPKRemovalConsumerScanRejectsInodeAliasAndMissingOptionalImage(t *testing.T) {
	for _, kind := range []string{"inode-alias", "deleted-absent-core"} {
		t.Run(kind, func(t *testing.T) {
			f := newAPKRemovalConsumerFixture(t)
			image := filepath.Join(filepath.Dir(f.scanner.cliPath), "administrator-alias")
			if kind == "inode-alias" {
				if err := os.Link(f.scanner.cliPath, image); err != nil {
					t.Fatal(err)
				}
				f.images.CLI = apkRemovalConsumerFixtureImage(t, filepath.Dir(f.scanner.procRoot), f.scanner.cliPath)
			} else {
				image = f.scanner.corePath + " (deleted)"
				if err := os.Rename(f.scanner.corePath, image); err != nil {
					t.Fatal(err)
				}
				f.images.Core = nativeActivationRuntimeFile{}
			}
			f.process(t, "201", image, "list")
			if err := f.scanner.scanRemovalConsumers(t.Context(), f.images); err == nil || !strings.Contains(err.Error(), "consumer remains active") {
				t.Fatal("exact aliased inode or deleted optional consumer was missed", err)
			}
		})
	}
}

func TestAPKRemovalConsumerScanRejectsPIDAndSourceChurn(t *testing.T) {
	for _, kind := range []string{"new-pid", "final-new-pid", "exited-pid", "reused-pid", "source-bytes", "proc-root"} {
		t.Run(kind, func(t *testing.T) {
			f := newAPKRemovalConsumerFixture(t)
			f.process(t, "303", f.outside)
			calls := 0
			f.scanner.readDir = func(path string) ([]os.DirEntry, error) {
				calls++
				at := 2
				if kind == "final-new-pid" || kind == "source-bytes" || kind == "proc-root" {
					at = 3
				}
				if calls == at {
					switch kind {
					case "new-pid", "final-new-pid":
						f.process(t, "304", f.outside)
					case "exited-pid":
						if err := os.RemoveAll(filepath.Join(path, "303")); err != nil {
							t.Fatal(err)
						}
					case "reused-pid":
						writeAPKRemovalConsumerStat(t, path, "303", 999, "S", 0)
					case "source-bytes":
						if err := os.WriteFile(f.scanner.cliPath, []byte("substituted source"), 0600); err != nil {
							t.Fatal(err)
						}
					case "proc-root":
						if err := os.Rename(path, path+"-retained"); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(path, 0700); err != nil {
							t.Fatal(err)
						}
						f.process(t, "100", f.outside)
						f.process(t, "303", f.outside)
					}
				}
				return os.ReadDir(path)
			}
			if err := f.scanner.scanRemovalConsumers(t.Context(), f.images); err == nil {
				t.Fatal("changing process inventory or executable source admitted")
			}
		})
	}
}

func TestAPKRemovalConsumerScanRefusesUnreadableAndUnboundEvidence(t *testing.T) {
	for _, kind := range []string{"exe-permission", "live-no-exe", "missing-stat", "symlink-stat", "malformed-stat", "wrong-source-hash", "wrong-source-inode", "unbound-optional", "no-cli", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			f := newAPKRemovalConsumerFixture(t)
			ctx := t.Context()
			path := filepath.Join(f.scanner.procRoot, "100")
			switch kind {
			case "exe-permission":
				f.scanner.stat = func(name string) (os.FileInfo, error) {
					if name == filepath.Join(path, "exe") {
						return nil, os.ErrPermission
					}
					return os.Stat(name)
				}
			case "live-no-exe":
				if err := os.Remove(filepath.Join(path, "exe")); err != nil {
					t.Fatal(err)
				}
			case "missing-stat", "symlink-stat":
				if err := os.Remove(filepath.Join(path, "stat")); err != nil {
					t.Fatal(err)
				}
				if kind == "symlink-stat" {
					if err := os.Symlink(f.outside, filepath.Join(path, "stat")); err != nil {
						t.Fatal(err)
					}
				}
			case "malformed-stat":
				if err := os.WriteFile(filepath.Join(path, "stat"), []byte("101 (wrong pid) S 1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-source-hash":
				f.images.CLI.SHA256 = strings.Repeat("f", 64)
			case "wrong-source-inode":
				f.images.CLI.Identity.Inode++
			case "unbound-optional":
				f.images.TUI = nativeActivationRuntimeFile{}
			case "no-cli":
				f.images.CLI = nativeActivationRuntimeFile{}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := f.scanner.scanRemovalConsumers(ctx, f.images)
			if err == nil {
				t.Fatal("unreadable or unbound process source was admitted")
			}
			if kind == "exe-permission" && !errors.Is(err, os.ErrPermission) {
				t.Fatal("unreadable evidence error was hidden", err)
			}
		})
	}
}

func TestAPKRemovalConsumerStatUsesExactPIDAndStart(t *testing.T) {
	for _, raw := range []string{"", "100 (x) S", fmt.Sprintf("100 (x) %s", strings.Repeat("0 ", 20))} {
		if _, err := decodeAPKRemovalConsumerStat([]byte(raw), 100); err == nil {
			t.Fatal("incomplete process identity admitted")
		}
	}
}
