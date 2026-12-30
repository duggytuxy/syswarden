package integrity

import (
	"context"
	"os"
	"slices"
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
	if p.DescriptorLimit == 0 && p.OwnerUID == "" && !p.PrivateReadOnly && p.Descendants == nil && p.ApprovalFiles == nil {
		return nil
	}
	required, err := p.CaptureDescriptors(scope)
	if err != nil {
		return err
	}
	if p.DescriptorLimit != 0 && p.DescriptorLimit < required {
		return ErrCaptureLimit
	}
	if p.PrivateReadOnly && p.OwnerUID == "" {
		return ErrCaptureScope
	}
	if p.ApprovalFiles != nil {
		if len(p.ApprovalFiles) != len(scope.Paths) || !validSelection(p.ApprovalFiles, scope.Root, false) {
			return ErrCaptureScope
		}
		for i, file := range p.ApprovalFiles {
			if file.Path != scope.Paths[i] {
				return ErrCaptureScope
			}
		}
	}
	if p.Descendants != nil {
		names := captureParentNames(scope.Paths)
		if len(names) != len(p.Descendants) {
			return ErrCaptureScope
		}
		seen := map[string]bool{scope.Root.Inode: true}
		for i, pin := range p.Descendants {
			id := pin.Directory
			if pin.Path != names[i] || !validRoot(id) || id.Device != scope.Root.Device || seen[id.Inode] || !validHash(pin.XAttrsSHA256) {
				return ErrCaptureScope
			}
			seen[id.Inode] = true
		}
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
		for _, pin := range p.Descendants {
			if !protected(pin.Directory) {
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

// DirectoryPin binds one directory beneath the approved root to independent
// enrollment. Never derive these values from a pending approval.
type DirectoryPin struct {
	Path         string `json:"-"`
	Directory    Root   `json:"-"`
	XAttrsSHA256 string `json:"-"`
}

type capturePolicy struct {
	ownerUID        string
	privateReadOnly bool
	descendants     []DirectoryPin
}

func (p LocationPolicy) selectionPolicy() capturePolicy {
	return capturePolicy{ownerUID: p.OwnerUID, privateReadOnly: p.PrivateReadOnly, descendants: slices.Clone(p.Descendants)}
}

func (p capturePolicy) permits(parents, files []capturePin) bool {
	if p.ownerUID != "" && (!protectedPins(parents, p.ownerUID) || !protectedPins(files, p.ownerUID)) {
		return false
	}
	if p.privateReadOnly {
		for _, file := range files {
			if file.fd >= 0 && file.st.Mode&07777 != 0400 {
				return false
			}
		}
	}
	return true
}

// Read only through the held descriptors. A missing enrolled directory is
// a policy failure, even when reconciliation permits absent file leaves.
func (p capturePolicy) verifyDirectories(ctx context.Context, parents []capturePin) error {
	if p.descendants == nil {
		return nil
	}
	if len(p.descendants) != len(parents) {
		return ErrCaptureScope
	}
	budget := maxTotalAttrs
	for i, pin := range p.descendants {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := parents[i]
		if dir.fd < 0 || dir.name != pin.Path || captureIdentity(dir.st) != pin.Directory {
			return ErrCaptureChanged
		}
		digest, err := directoryAttrs(dir.fd, dir.st, &budget)
		if err != nil {
			return err
		}
		if digest != pin.XAttrsSHA256 {
			return ErrCaptureChanged
		}
	}
	return nil
}

func (b *rootBinding) capture(ctx context.Context, root *os.File, scope Scope, allowMissing bool) (Root, []File, error) {
	var policy capturePolicy
	if b != nil {
		policy = b.selection
	}
	return captureWithPolicy(ctx, root, scope.Paths, scope.Root, b.readCapture, allowMissing, policy)
}
