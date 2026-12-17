package observation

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
