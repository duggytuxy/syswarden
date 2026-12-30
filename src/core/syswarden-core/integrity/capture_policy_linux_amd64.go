package integrity

import (
	"context"
	"os"
	"strconv"
)

// CaptureDescriptors returns the peak descriptor allowance for one live
// approval and its monitor, excluding the caller, audit and runtime.
// This calculation opens nothing and cannot reserve process capacity.
func (p LocationPolicy) CaptureDescriptors(scope Scope) (int, error) {
	if _, err := locationNames(p.Chain, scope); err != nil {
		return 0, err
	}
	// Hold the anchor and each directory through the root. Installation
	// also needs inotify, a root duplicate, procfs, every distinct watch
	// target (including ".") and one transient binding check. Capture
	// omits "." but may need two temporary descriptors for the location.
	return 1 + len(p.Chain) + 3 + len(notificationTargets(scope.Paths)) + 1, nil
}

func (p LocationPolicy) admit(scope Scope) error {
	if p.DescriptorLimit == 0 && p.OwnerUID == "" {
		return nil
	}
	required, err := p.CaptureDescriptors(scope)
	if err != nil {
		return err
	}
	if p.DescriptorLimit != 0 && p.DescriptorLimit < required {
		return ErrCaptureLimit
	}
	if p.OwnerUID != "" {
		protected := func(r Root) bool {
			// locationNames validated canonical unsigned decimal values.
			mode, err := strconv.ParseUint(r.Mode, 10, 16)
			return err == nil && r.UID == p.OwnerUID && mode&0022 == 0
		}
		if !protected(scope.Root) {
			return ErrCaptureScope
		}
		for _, entry := range p.Chain {
			if !protected(entry.Parent) {
				return ErrCaptureScope
			}
		}
	}
	return nil
}

func protectedPins(pins []capturePin, owner string) bool {
	for _, p := range pins {
		// Only a monitor can have absent entries. The repeated absence
		// checks in captureSelection still apply to every missing path.
		if p.fd >= 0 && (p.st.Mode&0022 != 0 || strconv.FormatUint(uint64(p.st.Uid), 10) != owner) {
			return false
		}
	}
	return true
}

func (b *rootBinding) capture(ctx context.Context, root *os.File, scope Scope, allowMissing bool) (Root, []File, error) {
	var owner string
	if b != nil {
		owner = b.ownerUID
	}
	return captureOwnedSelection(ctx, root, scope.Paths, scope.Root, b.readCapture, allowMissing, owner)
}
