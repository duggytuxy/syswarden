//go:build linux

package system

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// VerifiedNativeDEB identifies the submitted immutable archive. This observation
// grants no manager authority and is never stored as an installation decision.
type VerifiedNativeDEB struct {
	Package      string `json:"package"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	KeyID        string `json:"key_id"`
}

// VerifyNativeDEBForInstall authenticates the bundle with the compiled release
// trust roots and compares its signed archive to the caller's sealed descriptor.
// The caller retains its own reference for submission to the package manager.
func VerifyNativeDEBForInstall(ctx context.Context, bundle, version, name string, descriptor int32) (VerifiedNativeDEB, error) {
	return verifyNativeDEBDescriptors(ctx, bundle, version, name, descriptor, nil)
}

// VerifyNativeDEBOpenedArchive also compares an independently supplied read
// descriptor to the retained immutable object. It does not attest the opener,
// the timing of the open or the completion of any package-manager action.
func VerifyNativeDEBOpenedArchive(ctx context.Context, bundle, version, name string, descriptor, opened int32) (VerifiedNativeDEB, error) {
	return verifyNativeDEBDescriptors(ctx, bundle, version, name, descriptor, &opened)
}

func verifyNativeDEBDescriptors(ctx context.Context, bundle, version, name string, descriptor int32, opened *int32) (_ VerifiedNativeDEB, result error) {
	var empty VerifiedNativeDEB
	if descriptor < 3 {
		return empty, errors.New("a separate inherited Debian archive descriptor is required")
	}
	minimum := 3
	var readerDescriptor uintptr
	if opened != nil {
		other := *opened
		if other < 3 || other == descriptor {
			return empty, errors.New("a different inherited read descriptor of at least 3 is required")
		}
		readerDescriptor = uintptr(other)
		// A duplicate must never occupy either input slot, even when an
		// invalid descriptor refers to a slot which is currently unused.
		minimum = int(max(descriptor, other)) + 1
	}
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return empty, err
	}
	defer cancel()
	fd, err := unix.FcntlInt(uintptr(descriptor), unix.F_DUPFD_CLOEXEC, minimum)
	if err != nil {
		return empty, errors.Join(errors.New("cannot retain the submitted Debian archive descriptor"), err)
	}
	file := os.NewFile(uintptr(fd), "submitted Debian archive")
	defer func() { result = errors.Join(result, file.Close()) }()

	if opened != nil {
		readFD, err := unix.FcntlInt(readerDescriptor, unix.F_DUPFD_CLOEXEC, minimum)
		if err != nil {
			return empty, errors.Join(errors.New("cannot retain the supplied Debian read descriptor"), err)
		}
		reader := os.NewFile(uintptr(readFD), "opened Debian archive")
		defer func() { result = errors.Join(result, reader.Close()) }()
		if err := matchOpenedDEB(file, reader); err != nil {
			return empty, err
		}
	}

	spec, _, err := openDEBInstallBundle(ctx, bundle, name, version, nil)
	if err != nil {
		return empty, err
	}
	return identifySubmittedDEB(ctx, file, spec)
}

func matchOpenedDEB(retained, opened *os.File) error {
	flags, err := unix.FcntlInt(opened.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_PATH != 0 || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.Join(errors.New("the opened Debian descriptor must permit read-only access"), err)
	}
	original, err := retained.Stat()
	if err != nil {
		return err
	}
	reader, err := opened.Stat()
	if err != nil {
		return err
	}
	if !original.Mode().IsRegular() || !os.SameFile(original, reader) {
		return errors.New("the opened Debian archive is not the retained file object")
	}
	return nil
}

func identifySubmittedDEB(ctx context.Context, file *os.File, spec debInstallArchive) (VerifiedNativeDEB, error) {
	if err := verifyDEBInstallSnapshot(ctx, file, spec.Artifact); err != nil {
		return VerifiedNativeDEB{}, err
	}
	return VerifiedNativeDEB{
		Package: spec.Artifact.PackageName, Version: spec.Version, Architecture: spec.Artifact.Architecture,
		Size: spec.Artifact.Size, SHA256: spec.Artifact.SHA256, KeyID: spec.Key,
	}, nil
}
