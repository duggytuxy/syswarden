//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Proc rows are synthetic source observations. The three image descriptors,
// write leases, permission effects and final kernel lease checks are real.
func retainedRemovalConsumerFixture(t *testing.T) (apkRemovalConsumerFixture, [3]*nativeExecutableFenceAttempt) {
	t.Helper()
	f := newAPKRemovalConsumerFixture(t)
	var images [3]*nativeExecutableFenceAttempt
	for index, name := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		host, path, original := nativeFixedFenceFixture(t, name)
		a, err := prepareNativeExecutableFence(t.Context(), host, name, original)
		if a != nil {
			t.Cleanup(func() { _ = a.close() })
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := a.selectRetainedLease(t.Context()); err != nil {
			t.Fatal(err)
		}
		images[index] = a
		switch index {
		case 0:
			f.scanner.cliPath, f.images.CLI = path, a.image.original
		case 1:
			f.scanner.tuiPath, f.images.TUI = path, a.image.original
		case 2:
			f.scanner.corePath, f.images.Core = path, a.image.original
		}
	}
	return f, images
}

func TestAPKRemovalRetainedConsumerScanDoesNotBreakItsOwnLeases(t *testing.T) {
	f, images := retainedRemovalConsumerFixture(t)
	for _, phase := range []string{"original", "fenced", "restored"} {
		if phase == "fenced" {
			for _, a := range images {
				if err := a.commitRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			f.images = apkRemovalConsumerImages{images[0].image.fenced, images[1].image.fenced, images[2].image.fenced}
		}
		if phase == "restored" {
			for _, a := range images {
				if err := a.restoreRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			f.images = apkRemovalConsumerImages{images[0].image.fenced, images[1].image.fenced, images[2].image.fenced}
		}
		if err := f.scanner.scanRemovalConsumersWithImages(t.Context(), f.images, &images); err != nil {
			t.Fatal("retained descriptor scan rejected stable independent proc evidence", phase, err)
		}
		for _, a := range images {
			requireActualRetainedWriteLease(t, a)
		}
	}
}

func TestAPKRemovalRetainedConsumerScanStillRejectsDeletedReaders(t *testing.T) {
	for _, role := range []string{"CLI", "TUI", "Core"} {
		t.Run(role, func(t *testing.T) {
			f, images := retainedRemovalConsumerFixture(t)
			path := map[string]string{"CLI": f.scanner.cliPath, "TUI": f.scanner.tuiPath, "Core": f.scanner.corePath}[role]
			deleted := path + " (deleted)"
			if err := os.WriteFile(deleted, []byte("different deleted installed image"), 0600); err != nil {
				t.Fatal(err)
			}
			f.process(t, "202", deleted, "list")
			if err := os.Remove(filepath.Join(f.scanner.procRoot, "202", "cmdline")); err != nil {
				t.Fatal(err)
			}
			err := f.scanner.scanRemovalConsumersWithImages(t.Context(), f.images, &images)
			if err == nil || !strings.Contains(err.Error(), role+" consumer remains active") || !strings.Contains(err.Error(), "UID 1000") {
				t.Fatal("retained source observation exempted a deleted non-root reader", err)
			}
			for _, a := range images {
				requireActualRetainedWriteLease(t, a)
			}
		})
	}
}

func TestAPKRemovalRetainedConsumerScanRefusesCopiedAndSubstitutedImages(t *testing.T) {
	for _, kind := range []string{"copied", "source-name", "kernel-break"} {
		t.Run(kind, func(t *testing.T) {
			f, images := retainedRemovalConsumerFixture(t)
			switch kind {
			case "copied":
				copied := *images[0]
				images[0] = &copied
			case "source-name":
				f.scanner.cliPath = f.outside
			case "kernel-break":
				fd, err := unix.Open(f.scanner.cliPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if fd >= 0 {
					if closeErr := unix.Close(fd); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
				if err != unix.EWOULDBLOCK {
					t.Fatal("expected actual write-lease contention", err)
				}
			}
			if err := f.scanner.scanRemovalConsumersWithImages(t.Context(), f.images, &images); err == nil {
				t.Fatal("retained source scan accepted altered original custody", kind)
			}
		})
	}
}

func TestAPKRemovalServiceObservationRefusesInstalledAliasBeforeRead(t *testing.T) {
	host, _, original := historicalExecutableFixture(t)
	if err := mkdirAllSystemTestAt(host, filepath.Join("etc", "init.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../"+qualificationPackageCLIPath, filepath.Join(host, "etc", "init.d", "administrator-alias")); err != nil {
		t.Fatal(err)
	}
	a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
	if a != nil {
		defer a.close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := a.commitRetainingLease(t.Context()); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := &nativeOpenRCRead{host: nativeOpenRCObserver{host, systemTestUID(t), systemTestGID(t)}, root: root, proofs: map[string]nativeOpenRCProof{}, avoidImageReads: [3]apkTransitionIdentity{original.Identity}}
	if err := activationOpenRCCompatibilityAlias(r, "etc/init.d/administrator-alias", []string{"syswarden-core", "syswarden-firewall"}); err != nil {
		t.Fatal("original alias did not reach metadata-only endpoint observation", err)
	}
	if _, ok := r.proofs[qualificationPackageCLIPath]; !ok {
		t.Fatal("alias fixture did not resolve the actual retained image")
	}
	if _, err := r.file(qualificationPackageCLIPath, maximumAPKExecutionHelperBytes); err == nil || !strings.Contains(err.Error(), "refuses to reopen") {
		t.Fatal("service observer attempted an installed image read", err)
	}
	requireActualRetainedWriteLease(t, a)
}
