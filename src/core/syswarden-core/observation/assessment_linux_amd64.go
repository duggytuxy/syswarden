package observation

import (
	"os"

	"golang.org/x/sys/unix"
)

// CapabilityState describes only the calling thread at inspection time.
// A match does not attest the kernel configuration, attach point, policy,
// verifier outcome, namespace or credentials of another process.
type CapabilityState string

const (
	CapabilitiesUnknown     CapabilityState = ""
	CapabilitiesUnavailable CapabilityState = "unavailable"
	CapabilitiesMissing     CapabilityState = "missing"
	CapabilitiesExcess      CapabilityState = "excess"
	CapabilitiesMatched     CapabilityState = "matched"
)

// NativeState is independent evidence supplied by an authorized caller.
// No native observation is inferred from optional sensor availability.
type NativeState uint8

const (
	NativeUnknown NativeState = iota
	NativeObserved
	NativeDegraded
	NativeUnavailable
)

type NativeSources struct {
	Logs, Audit, Notifications, Reconciliation, Filtering NativeState
}

func (n NativeSources) normalize() NativeSources {
	for _, field := range []*NativeState{&n.Logs, &n.Audit, &n.Notifications, &n.Reconciliation, &n.Filtering} {
		if *field > NativeUnavailable {
			*field = NativeUnknown
		}
	}
	return n
}

func (n NativeSources) Incomplete() bool {
	return n.Logs != NativeObserved || n.Audit != NativeObserved || n.Notifications != NativeObserved ||
		n.Reconciliation != NativeObserved || n.Filtering != NativeObserved
}

// Request opts into a read-only diagnostic. ExpectedBTF must come from an
// independently reviewed profile for the intended host and sensor artifact.
// A zero digest explicitly means that no such reference is available.
type Request struct {
	Inspect     bool
	ExpectedBTF [32]byte
}

type Disposition string

const (
	NotRequested Disposition = "not_requested"
	Deferred     Disposition = "deferred"
)

// Assessment has no enabled state, executable handle or policy operation.
// Even a complete diagnostic leaves optional coverage reduced.
type Assessment struct {
	Disposition     Disposition
	ReducedCoverage bool
	Capabilities    CapabilityState
	Metadata        BTFState
	Native          NativeSources
}

// Assess performs no inspection by default. The opt-in path reads only
// the current thread's capabilities and the kernel's fixed BTF file.
// No BPF syscall, program load, attachment or policy change is attempted.
func Assess(request Request, native NativeSources) Assessment {
	return assess(request, native, currentCapabilities, kernelBTF)
}

func assess(request Request, native NativeSources, caps func() CapabilityState, btf func([32]byte) BTFState) Assessment {
	result := Assessment{Disposition: NotRequested, ReducedCoverage: true, Native: native.normalize()}
	if !request.Inspect {
		return result
	}
	result.Disposition = Deferred
	result.Capabilities = caps()
	result.Metadata = btf(request.ExpectedBTF)
	return result
}

// The proposed tracing profile excludes broad administrator privileges.
// A diagnostic needs no capability grant of its own.
func classifyCapabilities(effective, permitted, inheritable uint64) CapabilityState {
	const pair uint64 = 1<<unix.CAP_BPF | 1<<unix.CAP_PERFMON
	if (effective|permitted)&^pair != 0 || inheritable != 0 {
		return CapabilitiesExcess
	}
	if effective != pair || permitted != pair {
		return CapabilitiesMissing
	}
	return CapabilitiesMatched
}

func currentCapabilities() CapabilityState {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var words [2]unix.CapUserData
	if err := unix.Capget(&header, &words[0]); err != nil || header.Version != unix.LINUX_CAPABILITY_VERSION_3 {
		return CapabilitiesUnavailable
	}
	join := func(low, high uint32) uint64 { return uint64(low) | uint64(high)<<32 }
	return classifyCapabilities(join(words[0].Effective, words[1].Effective),
		join(words[0].Permitted, words[1].Permitted), join(words[0].Inheritable, words[1].Inheritable))
}

func sysfs(fd int) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.SYSFS_MAGIC
}

func kernelBTF(expected [32]byte) BTFState {
	dir, err := unix.Open("/sys", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return BTFUnavailable
	}
	state := inspectSysfs(dir, expected)
	if unix.Close(dir) != nil {
		return BTFUnavailable
	}
	return state
}

func inspectSysfs(dir int, expected [32]byte) BTFState {
	if !sysfs(dir) {
		return BTFUnavailable
	}
	fd, err := unix.Openat2(dir, "kernel/btf/vmlinux", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return BTFUnavailable
	}
	file := os.NewFile(uintptr(fd), "kernel-btf")
	state := BTFUnavailable
	var st unix.Stat_t
	if sysfs(fd) && unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size >= 0 {
		if st.Size > MaxBTFBytes {
			state = BTFTooLarge
		} else {
			state = inspectBTF(file, expected)
		}
	}
	if file.Close() != nil {
		return BTFUnavailable
	}
	return state
}
