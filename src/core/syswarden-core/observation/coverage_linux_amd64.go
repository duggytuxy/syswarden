package observation

import v5 "syswarden-core/contracts/v5"

// LocalAssessment is independent input for a private inspection. Resolve
// the node, epoch, capture time and file interruptions at the source. A
// zero value means the caller has no report for this inspection.
type LocalAssessment struct {
	Identity   v5.NodeIdentity `json:"-"`
	ObservedAt int64           `json:"-"`
	Assessment Assessment      `json:"-"`
	Gaps       FileGaps        `json:"-"`
}

// LocalCoverage omits diagnostic details and never establishes an effect.
type LocalCoverage struct {
	Missing, ReducedCoverage bool          `json:"-"`
	Disposition              Disposition   `json:"-"`
	Native                   NativeSources `json:"-"`
}

// At requires the same enrolled node and inspection second. An unavailable
// report leaves every source unknown. A malformed or stale report cannot
// be treated as an absent one.
func (a LocalAssessment) At(identity v5.NodeIdentity, now int64) (LocalCoverage, bool) {
	if identity.Validate() != nil || now <= 0 || now > 253402300799 {
		return LocalCoverage{}, false
	}
	if a == (LocalAssessment{}) {
		return LocalCoverage{Missing: true, ReducedCoverage: true}, true
	}
	if a.Identity != identity || a.ObservedAt != now {
		return LocalCoverage{}, false
	}
	disposition, sources, ok := a.Assessment.CoverageWithFileGaps(a.Gaps)
	if !ok {
		return LocalCoverage{}, false
	}
	return LocalCoverage{ReducedCoverage: true, Disposition: disposition, Native: sources}, true
}

// AtScan preserves the independent input and adds interruptions from the
// acknowledged file scan at that instant. An absent report stays missing.
func (a LocalAssessment) AtScan(identity v5.NodeIdentity, now int64, gaps FileGaps) (LocalCoverage, bool) {
	if a != (LocalAssessment{}) {
		a.Gaps = a.Gaps.Merge(gaps)
	}
	return a.At(identity, now)
}

// FileGaps records reported interruptions in one authorized historical
// window. A false field cannot establish continuous monitoring.
type FileGaps struct {
	Stale, Overflow, Invalidated, ScanOnly, Incomplete bool `json:"-"`
}

// Merge preserves each reported interruption across one authorized history.
// The caller verifies continuity and scope before combining reports.
func (g FileGaps) Merge(other FileGaps) FileGaps {
	return FileGaps{
		Stale:       g.Stale || other.Stale,
		Overflow:    g.Overflow || other.Overflow,
		Invalidated: g.Invalidated || other.Invalidated,
		ScanOnly:    g.ScanOnly || other.ScanOnly,
		Incomplete:  g.Incomplete || other.Incomplete,
	}
}

// CoverageWithFileGaps projects independently supplied native states for
// the same window. File reports can only downgrade an observed source.
// Optional diagnostics cannot clear gaps or enable a sensor.
func (a Assessment) CoverageWithFileGaps(g FileGaps) (Disposition, NativeSources, bool) {
	disposition, sources, ok := a.Coverage()
	if !ok {
		return "", NativeSources{}, false
	}
	if sources.Notifications == NativeObserved && (g.Overflow || g.Invalidated || g.ScanOnly) {
		sources.Notifications = NativeDegraded
	}
	if sources.Reconciliation == NativeObserved && (g.Stale || g.Incomplete) {
		sources.Reconciliation = NativeDegraded
	}
	return disposition, sources, true
}

// Coverage validates an assessment for a private historical read. The
// recipient gets only the disposition and five native source states. Even
// matched prerequisites do not produce an enabled or an enforcing state.
func (a Assessment) Coverage() (Disposition, NativeSources, bool) {
	if !a.ReducedCoverage || a.Native.normalize() != a.Native {
		return "", NativeSources{}, false
	}
	switch a.Disposition {
	case NotRequested:
		if a.Capabilities != CapabilitiesUnknown || a.Metadata != BTFUnknown {
			return "", NativeSources{}, false
		}
	case Deferred:
		switch a.Capabilities {
		case CapabilitiesUnavailable, CapabilitiesMissing, CapabilitiesExcess, CapabilitiesMatched:
		default:
			return "", NativeSources{}, false
		}
		switch a.Metadata {
		case BTFUnavailable, BTFInvalid, BTFTooLarge, BTFUnpinned, BTFMismatch, BTFMatched:
		default:
			return "", NativeSources{}, false
		}
	default:
		return "", NativeSources{}, false
	}
	return a.Disposition, a.Native, true
}
