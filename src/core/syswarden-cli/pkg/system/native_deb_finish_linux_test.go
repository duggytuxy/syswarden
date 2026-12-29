//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDEBFinishTerminalInventory(t *testing.T) {
	const original = "Package: syswarden-base\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.00.1\n"
	const foreign = "Package: admin-fixture\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1.0\nDescription: admin\n original unrelated selection\n"
	inspect := func(raw string) (debFinishInventory, error) {
		return debFinishStatusInventory([]byte(raw), "syswarden-base")
	}
	before, err := inspect(original + "\n" + foreign)
	if err != nil {
		t.Fatal(err)
	}
	after, err := inspect(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := before.verifyRetired(after); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		original + "\n" + foreign,
		strings.Replace(original, "install ok installed", "deinstall ok config-files", 1) + "\n" + foreign,
		strings.Replace(original, "ok installed", "ok half-configured", 1) + "\n" + foreign,
		strings.Replace(original, "Architecture: amd64", "Architecture: i386", 1) + "\n" + foreign,
		strings.Replace(original, "syswarden-base", "syswarden", 1) + "\n" + foreign,
		strings.Replace(foreign, "hold", "install", 1),
		foreign + "Triggers-Pending: pending-trigger\n",
		foreign + "Triggers-Awaited: pending-provider\n",
		strings.Replace(foreign, "1.0", "1.1", 1),
		strings.Replace(foreign, "unrelated selection", "other contents", 1),
		foreign + "\n" + foreign,
	} {
		now, err := inspect(raw)
		if err == nil && before.verifyRetired(now) == nil {
			t.Errorf("unsafe state accepted: %q", raw)
		}
	}
}

func openTestDEBFinishBackend(t *testing.T, dir string) *debFinishBackend {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := exactRemovalArtifactIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openDEBFinishBackend(dir, id.uid, id.gid)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("filesystem lacks generation support: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.close(); err != nil {
			t.Error(err)
		}
	})
	return b
}

func TestDEBFinishBackendExcludesAndRevalidates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lock")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	b := openTestDEBFinishBackend(t, dir)
	foreign, err := b.parent.root.OpenFile("lock", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	try := func(kind int16) error {
		fl := unix.Flock_t{Type: kind}
		return unix.FcntlFlock(foreign.Fd(), unix.F_SETLK, &fl)
	}
	ran := false
	if err := b.withLease(t.Context(), b.origin, func() error {
		ran = true
		if err := try(unix.F_WRLCK); !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) {
			t.Fatalf("dpkg-compatible writer was not excluded: %v", err)
		}
		return nil
	}); err != nil || !ran {
		t.Fatalf("lease: %t %v", ran, err)
	}
	if err := try(unix.F_WRLCK); err != nil {
		t.Fatal(err)
	}
	if err := b.withLease(t.Context(), b.origin, func() error { t.Fatal("entered with active writer"); return nil }); !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) {
		t.Fatalf("writer contention: %v", err)
	}
	if err := try(unix.F_UNLCK); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := b.withLease(context.Background(), b.origin, func() error { t.Fatal("entered after replacement"); return nil }); err == nil {
		t.Fatal("accepted a replacement lock")
	}
}

func TestDEBFinishStatusPredecessorRejectsABARotation(t *testing.T) {
	const foreign = "Package: independent\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1\n"
	const selected = "Package: syswarden\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.00.1\n"
	dir := t.TempDir()
	for _, d := range []string{"info", "updates"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	// The status files reproduce dpkg's public mode inside a private test root.
	b := openTestDEBFinishBackend(t, dir)
	root := b.parent.root
	if err := root.WriteFile("status", []byte(selected+"\n"+foreign), 0644); err != nil { // #nosec G306 -- [0644] Reproduce the exact 0644 dpkg status mode required for the initial checkpoint.
		t.Fatal(err)
	}
	original, err := observeDEBFinishCheckpoint(b, "syswarden")
	if err != nil {
		t.Fatal(err)
	}
	rotate := func(next string) {
		t.Helper()
		if err := root.WriteFile("status-new", []byte(next), 0644); err != nil { // #nosec G306 -- [0644] Keep each new status generation at the exact 0644 mode checked during rotation.
			t.Fatal(err)
		}
		if err := root.Remove("status-old"); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := root.Link("status", "status-old"); err != nil {
			t.Fatal(err)
		}
		if err := root.Rename("status-new", "status"); err != nil {
			t.Fatal(err)
		}
	}
	rotate(foreign)
	check := func() error {
		return b.withLease(t.Context(), b.origin, func() error { _, err := original.terminal(b); return err })
	}
	if err := check(); err != nil {
		t.Fatalf("first expected checkpoint: %v", err)
	}
	for _, path := range []string{"updates/0000", "info/syswarden.postrm", "info/syswarden-base:amd64.list"} {
		leaf := filepath.Join(dir, path)
		if err := os.WriteFile(leaf, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := check(); err == nil {
			t.Errorf("accepted pending native metadata %s", path)
		}
		if err := os.Remove(leaf); err != nil {
			t.Fatal(err)
		}
	}
	rotate(strings.Replace(foreign, "hold", "install", 1))
	rotate(foreign)
	if err := check(); err == nil {
		t.Fatal("accepted ABA despite distinct physical predecessor")
	}
	originalBytes := selected + "\n" + foreign
	if err := root.WriteFile("status-old", []byte(originalBytes), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("same-byte replacement has no original generation")
	}
}

func TestDEBFinishTicketCommitmentAndApproval(t *testing.T) {
	i := debFinishIntent{Boot: "2619cd37-413f-4b9f-b15a-888f3e8aec05", Manager: apkNativeProcess{PID: 514, Start: 721}}
	name, raw := debFinishTicket(i)
	if name != "native-514-2619cd37-413f-4b9f-b15a-888f3e8aec05-721" || string(raw) != "2619cd37-413f-4b9f-b15a-888f3e8aec05 721\n" {
		t.Fatalf("unexpected route: %q %q", name, raw)
	}
	i.Manager.Start++
	other, _ := debFinishTicket(i)
	if name == other {
		t.Fatal("recycled PID reused a route")
	}
	path := t.TempDir()
	dir, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := debFinishCommitment(dir, "seal", raw, false); err == nil {
		t.Fatal("unpublished seal accepted")
	}
	if err := debFinishCommitment(dir, "seal", raw, true); err != nil {
		t.Fatal(err)
	}
	if err := debFinishCommitment(dir, "seal", raw, false); err != nil {
		t.Fatal(err)
	}
	if err := debFinishCommitment(dir, "seal", []byte("other"), true); err == nil {
		t.Fatal("rewrote original commitment")
	}
	first := debFinishReview{Boot: i.Boot, Barrier: "active"}
	digest, err := debFinishDigest(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := debFinishValidateApproval(false, digest, digest); err != nil {
		t.Fatal(err)
	}
	first.Barrier = "finalizing"
	changed, err := debFinishDigest(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := debFinishValidateApproval(false, digest, changed); err == nil {
		t.Fatal("accepted previous barrier location")
	}
	if err := debFinishValidateApproval(false, "", changed); err == nil {
		t.Fatal("implicit recovery approval accepted")
	}
}

func TestDEBFinishPrivateRetirement(t *testing.T) {
	for _, scenario := range []string{"clean", "interrupted", "same-bytes-replacement", "unknown-directory"} {
		t.Run(scenario, func(t *testing.T) {
			path := t.TempDir()
			dir, err := openExistingPinnedServiceDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			i := debFinishIntent{Boot: "7d15a6e3-9a7b-42f2-8cd1-0e055b137e80", Manager: apkNativeProcess{PID: 367, Start: 74}}
			ticket, contents := debFinishTicket(i)
			var seal debFinishSeal
			write := func(name string, data []byte, mode os.FileMode) debFinishFile {
				t.Helper()
				leaf := filepath.Join(path, name)
				if err := os.WriteFile(leaf, data, mode); err != nil {
					t.Fatal(err)
				}
				got, err := debFinishNamedFile(leaf, mode, 4096)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			seal.Ticket = write(ticket, contents, 0600)
			seal.RetainedPrerm = write("terminal-prerm", []byte("original archive control"), 0400)
			i.Helper = write(debFinishHelper, []byte("enrolled original"), 0500)
			if scenario == "interrupted" {
				if err := os.Remove(filepath.Join(path, ticket)); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(path, "terminal-prerm"), filepath.Join(path, "retiring-terminal-prerm")); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "same-bytes-replacement" {
				if err := os.Rename(filepath.Join(path, debFinishHelper), filepath.Join(t.TempDir(), "original")); err != nil {
					t.Fatal(err)
				}
				write(debFinishHelper, []byte("enrolled original"), 0500)
			}
			if scenario == "unknown-directory" {
				if err := os.Mkdir(filepath.Join(path, "retiring-directory-13"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = debFinishRetirePrivate(dir, i, seal, debFinishClosed{})
			if scenario == "clean" || scenario == "interrupted" {
				if err != nil {
					t.Fatal(err)
				}
				states, err := os.ReadDir(path)
				if err != nil || len(states) != 1 || states[0].Name() != "finished.json" {
					t.Fatalf("private closure inventory %v %v", states, err)
				}
			} else {
				if err == nil {
					t.Fatal("ambiguous retirement accepted")
				}
				if _, err := os.Stat(filepath.Join(path, ticket)); err != nil {
					t.Fatal("unrelated or substituted retirement partially executed", err)
				}
				if _, err := os.Stat(filepath.Join(path, debFinishHelper)); err != nil {
					t.Fatal("changed helper removed", err)
				}
			}
		})
	}
}

func TestDEBFinishOriginalRequiresDirectPath(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "original")
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(original, "receipt"), []byte("private fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := debFinishNamedFile(filepath.Join(original, "receipt"), 0600, 128); err != nil {
		t.Fatal(err)
	}
	if _, err := debFinishNamedFile(filepath.Join(dir, "alias", "receipt"), 0600, 128); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlinked ancestry: %v", err)
	}
}
