package integrity

import (
	"context"
	"errors"
	"os"
	"slices"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// LocationPolicy requires independently enrolled visible directory attributes
// in addition to the complete chain. Supply one digest per Parent in chain
// order, then one for the signed scope's root. Protect this mapping separately
// from the signed baseline. Never derive it from a pending proposal.
type LocationPolicy struct {
	Chain        LocationChain `json:"-"`
	XAttrsSHA256 []string      `json:"-"`
	// Optional constraints for live capture. A zero ceiling uses only
	// the built-in selection bounds. An empty UID permits mixed owners.
	DescriptorLimit int    `json:"-"`
	OwnerUID        string `json:"-"`
	// PrivateReadOnly requires OwnerUID and exact mode 0400 for
	// present files. Descendants, when non-nil, covers every selected
	// subdirectory in order of first appearance in the approved paths.
	PrivateReadOnly bool           `json:"-"`
	Descendants     []DirectoryPin `json:"-"`
	// ApprovalFiles optionally requires the exact independently enrolled
	// file selection at approval and monitor startup. Live comparisons
	// must still report changes relative to the signed approval.
	ApprovalFiles []File `json:"-"`
}

// InspectDirectoryAttributes describes a trusted directory during enrollment.
// Verify reader privileges and the filesystem independently. The digest covers
// only visible names and values. It cannot grant approval or prove ownership.
func InspectDirectoryAttributes(dir *os.File, expected Root) (string, error) {
	fd, st, err := duplicateRoot(dir)
	if err != nil {
		return "", err
	}
	if captureIdentity(st) != expected {
		_ = unix.Close(fd)
		return "", ErrCaptureScope
	}
	budget := maxTotalAttrs
	digest, err := directoryAttrs(fd, st, &budget)
	if unix.Close(fd) != nil {
		return "", ErrCaptureUnavailable
	}
	return digest, err
}

// NewSession requires the complete policy before releasing a bound session.
// The caller retains the parent and journal. Close the session on every exit.
func (p LocationPolicy) NewSession(parent *os.File, authority Authority, before Head, log *journal.Segment, cursor contracts.JournalCursor) (BoundSession, error) {
	if err := p.admit(authority.Scope); err != nil {
		return BoundSession{}, err
	}
	s, err := NewChainedSession(parent, p.Chain, authority, before, log, cursor)
	if err != nil {
		return BoundSession{}, err
	}
	if !s.session.state.binding.bindAttributes(p.XAttrsSHA256) {
		_ = s.Close()
		return BoundSession{}, ErrCaptureScope
	}
	s.session.state.binding.selection = p.selectionPolicy()
	s.session.state.approvalFiles = slices.Clone(p.ApprovalFiles)
	return s, nil
}

// NewMonitor verifies the signed approval and the complete directory policy
// before monitoring. The caller retains the parent and journal. Close the
// monitor even after a failed poll.
func (p LocationPolicy) NewMonitor(parent *os.File, record BaselineRecord, log *journal.Segment, cursor contracts.JournalCursor) (Monitor, error) {
	if err := p.admit(record.Authority.Scope); err != nil {
		return Monitor{}, err
	}
	m, err := NewChainedMonitor(parent, p.Chain, record, log, cursor)
	if err != nil {
		return Monitor{}, err
	}
	if p.ApprovalFiles != nil && !slices.Equal(p.ApprovalFiles, m.state.files) {
		_ = m.Close()
		return Monitor{}, ErrApproval
	}
	if !m.state.binding.bindAttributes(p.XAttrsSHA256) {
		_ = m.Close()
		return Monitor{}, ErrCaptureScope
	}
	m.state.binding.selection = p.selectionPolicy()
	return m, nil
}

// Only called before releasing a newly constructed session or monitor.
func (b *rootBinding) bindAttributes(pins []string) bool {
	if len(pins) != len(b.ancestors)+2 {
		return false
	}
	for _, pin := range pins {
		if !validHash(pin) {
			return false
		}
	}
	b.attrs = slices.Clone(pins)
	return b.check() == nil
}

func (b *rootBinding) attributesMatch(base unix.Stat_t, leaf capturePin) bool {
	budget := maxTotalAttrs
	match := func(fd int, st unix.Stat_t, index int) bool {
		digest, err := directoryAttrs(fd, st, &budget)
		return err == nil && digest == b.attrs[index]
	}
	if !match(b.parent, base, 0) {
		return false
	}
	for i, p := range b.ancestors {
		if !match(p.fd, p.st, i+1) {
			return false
		}
	}
	return match(leaf.fd, leaf.st, len(b.attrs)-1)
}

// The pinned directory may be O_PATH. Obtain read access to that directory
// only, without looking up its original name or enumerating its contents.
func directoryAttrs(pin int, st unix.Stat_t, budget *int) (string, error) {
	fd, err := unix.Openat2(pin, ".", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return "", ErrCaptureUnavailable
	}
	if !sameCapture(fd, st) {
		_ = unix.Close(fd)
		return "", ErrCaptureChanged
	}
	digest, err := captureAttrs(context.Background(), fd, budget)
	stable := sameCapture(fd, st)
	if unix.Close(fd) != nil {
		return "", ErrCaptureUnavailable
	}
	if !stable {
		return "", ErrCaptureChanged
	}
	if err != nil {
		return "", err
	}
	return digest, nil
}

// ReviewLocation holds every enrolled directory through a private review.
// The caller must authorize the directory reads before entry. Call check
// after each authority lookup, serially and only within review. Keep any
// result private until this method succeeds. No file rows are captured.
func (p LocationPolicy) ReviewLocation(parent *os.File, scope Scope, review func(check func() error) error) (err error) {
	if review == nil {
		return ErrCaptureScope
	}
	binding, root, err := openLocation(parent, p.Chain, scope)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close(), binding.close()) }()
	if !binding.bindAttributes(p.XAttrsSHA256) {
		return ErrCaptureScope
	}
	chain, paths := slices.Clone(p.Chain), slices.Clone(scope.Paths)
	// A later restoration cannot clear an earlier failure. Check both the
	// borrowed parent and the descriptors held through the review.
	var failed error
	check := func() error {
		if failed != nil {
			return failed
		}
		id, err := InspectRoot(parent)
		if err != nil || id != binding.base || !slices.Equal(chain, p.Chain) ||
			!slices.Equal(paths, scope.Paths) || !slices.Equal(binding.attrs, p.XAttrsSHA256) {
			failed = ErrCaptureChanged
		} else {
			failed = binding.check()
		}
		return failed
	}
	if err := review(check); err != nil {
		return err
	}
	return check()
}
