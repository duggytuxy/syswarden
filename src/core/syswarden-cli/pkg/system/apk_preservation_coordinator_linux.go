//go:build linux

package system

import (
	"errors"
	"syscall"
)

// The candidate coordinator is authenticated by the retained package capability,
// not by its pathname, version output or caller environment. It remains distinct
// from the installed source whose publication and payload are preserved. This
// classification grants no execution approval or historical writer exclusion.
func apkPreservationCoordinatorRole(original nativeActivationBindingPlan, candidate NativeActivationCandidate, process apkNativeProcess) (bool, error) {
	if process.PID <= 1 || process.ParentPID <= 0 || process.Start == 0 || !validSHA256(process.Executable.SHA256) {
		return false, errors.New("APK preservation coordinator process identity is incomplete")
	}
	if process.Executable == original.Installed.CLI {
		return false, nil
	}
	review := candidate.Review()
	if !original.RuntimePolicy.preservation() || !original.validPublicationBinding(candidate) || original.Capability != review || candidate.descriptor != nativeActivationDescriptorFor(review.CLISHA256, review.CoreSHA256) {
		return false, errors.New("APK candidate coordinator lacks the exact retained preservation capability")
	}
	identity := process.Executable.Identity
	if identity.UID != 0 || identity.GID != 0 || identity.Links != 1 || identity.Device == 0 || identity.Inode == 0 || identity.Size <= 0 || identity.Size > maximumAPKExecutionHelperBytes ||
		(identity.Mode != syscall.S_IFREG|0700 && identity.Mode != syscall.S_IFREG|0750 && identity.Mode != syscall.S_IFREG|0755) || process.Executable.SHA256 != review.CLISHA256 {
		return false, errors.New("APK candidate coordinator differs from protected authenticated candidate bytes")
	}
	if identity.Device == original.Installed.CLI.Identity.Device && identity.Inode == original.Installed.CLI.Identity.Inode {
		return false, errors.New("APK candidate coordinator cannot substitute changed source metadata")
	}
	return true, nil
}

func sameAPKPreservationCoordinator(current, original apkNativeProcess, replaced, candidate bool) bool {
	if candidate {
		// An external candidate coordinator is never an installed payload member.
		// Native replacement cannot authorize unlinking or changing its inode.
		return current == original
	}
	phase := "pre-upgrade"
	if replaced {
		phase = "post-commit"
	}
	return sameAPKCoordinatorProcess(current, original, phase)
}
