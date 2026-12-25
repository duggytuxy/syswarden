package observation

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
