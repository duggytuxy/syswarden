//go:build linux

package system

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeRepairAdmissionRequiresOriginalSealedDescriptor(t *testing.T) {
	plan := nativeRepairContractFixture()
	plan.Schema = nativeRepairReceiptExecutionSchema
	payload := []byte("synthetic original archive bytes")
	artifact := plan.Source.Origin.Artifact.Artifact
	artifact.Size, artifact.SHA256 = int64(len(payload)), apkTransitionDigest(payload)
	plan.Source.Origin.Artifact.Artifact = artifact
	path := filepath.Join(t.TempDir(), "package.deb")
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	original, err := os.Open(path) // #nosec G304 -- Private test fixture.
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	sealed, err := sealNativeDEBArchive(t.Context(), original, artifact)
	if err != nil {
		t.Fatal(err)
	}
	defer sealed.Close()
	armed := nativeRepairArmed{Coordinator: apkNativeProcess{PID: os.Getpid()}, ArchiveDescriptor: int(sealed.Fd())}
	operand, err := nativeRepairArchiveOperand(plan, armed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed source after the sealed snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"original", "legacy", "legacy-with-fd", "wrong-pid", "wrong-fd", "unsealed", "wrong-hash", "wrong-size", "extra-option", "wrong-argv0", "proc-self", "leading-zero", "traversal", "closed", "missing-fd", "retained-path", "different-classifier-path", "unknown-schema"} {
		t.Run(kind, func(t *testing.T) {
			e, a := plan, armed
			p := operand
			args := []string{"/usr/bin/dpkg", "--install", p}
			switch kind {
			case "legacy":
				e.Schema = nativeRepairExecutionSchema
				a.ArchiveDescriptor = 0
				p = nativeRepairOriginalArchivePath(e.Source)
				args[2] = p
			case "legacy-with-fd":
				e.Schema = nativeRepairExecutionSchema
			case "wrong-pid":
				a.Coordinator.PID++
			case "wrong-fd":
				duplicate, err := unix.Dup(int(sealed.Fd()))
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(duplicate)
				p = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), duplicate)
				args[2] = p
			case "unsealed":
				a.ArchiveDescriptor = int(original.Fd())
				p = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), a.ArchiveDescriptor)
				args[2] = p
			case "wrong-hash":
				e.Source.Origin.Artifact.Artifact.SHA256 = strings.Repeat("0", 64)
			case "wrong-size":
				e.Source.Origin.Artifact.Artifact.Size++
			case "extra-option":
				args = append(args, "--")
			case "wrong-argv0":
				args[0] = "dpkg"
			case "proc-self":
				p = fmt.Sprintf("/proc/self/fd/%d", a.ArchiveDescriptor)
				args[2] = p
			case "leading-zero":
				p = fmt.Sprintf("/proc/%d/fd/0%d", os.Getpid(), a.ArchiveDescriptor)
				args[2] = p
			case "traversal":
				p = strings.ReplaceAll(p, "/fd/", "/fd/../fd/")
				args[2] = p
			case "closed":
				a.ArchiveDescriptor = 1<<31 - 1
				p = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), a.ArchiveDescriptor)
				args[2] = p
			case "missing-fd":
				a.ArchiveDescriptor = 0
			case "retained-path":
				p = nativeRepairOriginalArchivePath(e.Source)
				args[2] = p
			case "different-classifier-path":
				p = path
			case "unknown-schema":
				e.Schema = "other"
			}
			err := verifyNativeRepairAdmissionArchive(t.Context(), e, a, args, p)
			if (err == nil) != (kind == "original" || kind == "legacy") {
				t.Fatalf("admission returned %v", err)
			}
		})
	}
	for _, seal := range []int{unix.F_SEAL_SEAL, unix.F_SEAL_WRITE, unix.F_SEAL_GROW, unix.F_SEAL_SHRINK} {
		t.Run(fmt.Sprintf("missing-seal-%d", seal), func(t *testing.T) {
			fd, err := unix.MemfdCreate("repair-seal-test", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
			if err != nil {
				t.Fatal(err)
			}
			file := os.NewFile(uintptr(fd), "partial seals")
			defer file.Close()
			if _, err := file.Write(payload); err != nil {
				t.Fatal(err)
			}
			if _, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, debInstallSeals&^seal); err != nil {
				t.Fatal(err)
			}
			altered := armed
			altered.ArchiveDescriptor = fd
			candidate, err := nativeRepairArchiveOperand(plan, altered)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyNativeRepairAdmissionArchive(t.Context(), plan, altered, []string{"/usr/bin/dpkg", "--install", candidate}, candidate); err == nil {
				t.Fatal("identical signed bytes with incomplete seals were admitted")
			}
		})
	}
	read := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		b, err := os.ReadFile(args[1]) // #nosec G304 -- Pinned fixture descriptor selected by the native classifier.
		if err != nil || string(b) != string(payload) {
			t.Fatalf("classifier lost the sealed input: %v", err)
		}
		return []byte("syswarden-base\n"), nil
	}
	for _, pid := range []int{os.Getpid(), 1, 0, os.Getpid() + 1} {
		proc := apkNativeProcess{PID: os.Getpid(), ParentPID: pid}
		name, err := nativeAdmissionClassifyArchiveWith(t.Context(), proc, operand, read)
		if (err == nil) != (pid == os.Getpid()) || err == nil && name != "syswarden-base" {
			t.Fatalf("classification with parent %d returned %q, %v", pid, name, err)
		}
	}
}

func TestNativeRepairArchiveOperandRequiresCanonicalDescriptor(t *testing.T) {
	for _, v := range []string{"/proc/777/fd/0", "/proc/777/fd/02", "/proc/0777/fd/3", "/proc/777/fd/+3", "/proc/777/fd/2147483648", "/proc/777/fd/3/", "/proc/777/fd/3/../4", "/proc/self/fd/3", "/proc/778/fd/3"} {
		if nativeRepairCoordinatorDescriptor(v, 777) {
			t.Errorf("accepted noncanonical repair descriptor %q", v)
		}
	}
	if !nativeRepairCoordinatorDescriptor("/proc/777/fd/3", 777) {
		t.Fatal("canonical descriptor refused")
	}
}
