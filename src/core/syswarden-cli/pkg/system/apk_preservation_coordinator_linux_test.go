//go:build linux

package system

import (
	"strings"
	"syscall"
	"testing"
)

func apkCandidateCoordinatorFixture(t *testing.T) (nativeActivationBindingPlan, NativeActivationCandidate, apkNativeProcess) {
	t.Helper()
	sourceCLI, sourceCore := strings.Repeat("a", 64), strings.Repeat("b", 64)
	candidateCLI, candidateCore := strings.Repeat("c", 64), strings.Repeat("d", 64)
	raw, err := canonicalNativeActivationDescriptor(nativeActivationDescriptorFor(candidateCLI, candidateCore))
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := parseNativeActivationDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	sourceRaw, err := canonicalNativeActivationDescriptor(nativeActivationPublicationV2DescriptorFor(sourceCLI, sourceCore))
	if err != nil {
		t.Fatal(err)
	}
	original := nativeActivationBindingPlan{
		Schema: nativeInactiveBindingSchema, Format: packageFormatAPK,
		RuntimePolicy: inactivePolicyFixture(), Capability: candidate.Review(),
		SourcePublicationSHA256: apkTransitionDigest(sourceRaw),
		Installed:               nativeActivationRuntimeSnapshot{CLI: nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFREG | 0750, Links: 1, Size: 100}, SHA256: sourceCLI}, Core: nativeActivationRuntimeFile{SHA256: sourceCore}},
	}
	process := apkNativeProcess{PID: 321, ParentPID: 123, Start: 456, Executable: nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 3, Mode: syscall.S_IFREG | 0700, Links: 1, Size: 100}, SHA256: candidateCLI}}
	return original, candidate, process
}

func TestAPKPreservationCandidateCoordinatorRequiresRetainedAuthority(t *testing.T) {
	for _, name := range []string{"candidate", "source", "wrong-bytes", "changed-source-inode", "wrong-capability", "missing-capability", "legacy-candidate", "missing-source-contract", "wrong-format", "wrong-policy", "unlinked", "hardlink", "writable", "setuid", "not-executable", "non-root", "no-inode", "no-start", "no-pid", "no-parent"} {
		t.Run(name, func(t *testing.T) {
			original, candidate, process := apkCandidateCoordinatorFixture(t)
			switch name {
			case "source":
				process.Executable = original.Installed.CLI
			case "wrong-bytes":
				process.Executable.SHA256 = strings.Repeat("e", 64)
			case "changed-source-inode":
				process.Executable.Identity.Inode = original.Installed.CLI.Identity.Inode
			case "wrong-capability":
				original.Capability.CoreSHA256 = strings.Repeat("e", 64)
			case "missing-capability":
				candidate = NativeActivationCandidate{}
			case "legacy-candidate":
				raw, err := canonicalNativeActivationDescriptor(nativeActivationPublicationV2DescriptorFor(candidate.Review().CLISHA256, candidate.Review().CoreSHA256))
				if err != nil {
					t.Fatal(err)
				}
				candidate, err = parseNativeActivationDescriptor(raw)
				if err != nil {
					t.Fatal(err)
				}
				original.Capability = candidate.Review()
			case "missing-source-contract":
				original.SourcePublicationSHA256 = ""
			case "wrong-format":
				original.Format = packageFormatDEB
			case "wrong-policy":
				original.RuntimePolicy.LifecycleMode = ""
			case "unlinked":
				process.Executable.Identity.Links = 0
			case "hardlink":
				process.Executable.Identity.Links = 2
			case "writable":
				process.Executable.Identity.Mode |= 0020
			case "setuid":
				process.Executable.Identity.Mode |= syscall.S_ISUID
			case "not-executable":
				process.Executable.Identity.Mode = syscall.S_IFREG | 0600
			case "non-root":
				process.Executable.Identity.UID = 1000
			case "no-inode":
				process.Executable.Identity.Inode = 0
			case "no-start":
				process.Start = 0
			case "no-pid":
				process.PID = 1
			case "no-parent":
				process.ParentPID = 0
			}
			selected, err := apkPreservationCoordinatorRole(original, candidate, process)
			accepted := name == "candidate" || name == "source"
			if (err == nil) != accepted || accepted && selected != (name == "candidate") {
				t.Fatalf("classification candidate=%v error=%v", selected, err)
			}
		})
	}
}

func TestAPKPreservationCandidateCoordinatorCannotAdoptPayloadUnlink(t *testing.T) {
	_, _, original := apkCandidateCoordinatorFixture(t)
	if !sameAPKPreservationCoordinator(original, original, false, true) || !sameAPKPreservationCoordinator(original, original, true, true) {
		t.Fatal("unchanged external candidate refused")
	}
	for _, name := range []string{"unlinked", "replaced", "start", "parent", "bytes", "mode"} {
		current := original
		switch name {
		case "unlinked":
			current.Executable.Identity.Links = 0
			current.Executable.Identity.ChangedSec++
		case "replaced":
			current.Executable.Identity.Inode++
		case "start":
			current.Start++
		case "parent":
			current.ParentPID++
		case "bytes":
			current.Executable.SHA256 = strings.Repeat("e", 64)
		case "mode":
			current.Executable.Identity.Mode = syscall.S_IFREG | 0750
		}
		if sameAPKPreservationCoordinator(current, original, false, true) || sameAPKPreservationCoordinator(current, original, true, true) {
			t.Fatalf("external candidate change accepted: %s", name)
		}
		if name == "unlinked" && !sameAPKPreservationCoordinator(current, original, true, false) {
			t.Fatal("original installed-source unlink contract changed")
		}
	}
}
