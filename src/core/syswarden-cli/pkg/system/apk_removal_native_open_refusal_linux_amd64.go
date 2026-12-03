//go:build linux && amd64

package system

import "golang.org/x/sys/unix"

// This error retains bounded, already-decoded refusal data only. It grants no
// owner, retry or launch capability. Normal error formatting preserves the old
// generic message and never includes a fixture pathname or syscall arguments.
type apkRemovalNativeOpenRefusal struct {
	observation apkRemovalNativeOpenRefusalObservation
}

type apkRemovalNativeOpenRefusalObservation struct {
	Schema       string `json:"schema"`
	Sequence     uint64 `json:"sequence"`
	Syscall      uint64 `json:"syscall"`
	ResolvedPath string `json:"resolved_path"`
	Flags        uint64 `json:"flags"`
	DirFD        uint64 `json:"dirfd,omitempty"`
	DirFDDefined bool   `json:"dirfd_defined"`
	Mode         uint64 `json:"mode,omitempty"`
	ModeDefined  bool   `json:"mode_defined"`
}

func (e *apkRemovalNativeOpenRefusal) Error() string {
	return "APK pre-lock open requests unadmitted write or namespace effects"
}

func (e *apkRemovalNativeOpenRefusal) GoString() string { return e.Error() }

// Only the private native probe explicitly copies this data after controller
// cleanup. No public command or formatted production error emits these fields.
func (e *apkRemovalNativeOpenRefusal) observationCopy() apkRemovalNativeOpenRefusalObservation {
	return e.observation
}

func newAPKRemovalNativeOpenRefusal(sequence uint64, entry apkRemovalNativeSyscall, resolved string, flags, mode uint64) error {
	o := apkRemovalNativeOpenRefusalObservation{
		Schema: "syswarden-apk-native-open-refusal/v1", Sequence: sequence,
		Syscall: entry.Number, ResolvedPath: resolved, Flags: flags,
		DirFDDefined: entry.Number == unix.SYS_OPENAT,
		ModeDefined:  flags&unix.O_CREAT != 0 || flags&unix.O_TMPFILE == unix.O_TMPFILE,
	}
	if o.DirFDDefined {
		o.DirFD = entry.Arguments[0]
	}
	if o.ModeDefined {
		o.Mode = mode
	}
	return &apkRemovalNativeOpenRefusal{observation: o}
}
