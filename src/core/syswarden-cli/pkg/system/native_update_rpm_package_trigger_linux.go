//go:build linux

package system

import "errors"

// RPM lib/psm.c handleOneTrigger and runTriggers compare the triggering header's
// NAME exactly, before version matching. A provided capability, prefix or glob
// is not that package name. Keep all selected-name matches refused regardless
// of version or phase; this predicate grants no trigger execution authority.
// Source: RPM 13b4521341781293c41ac898aa9c2d2f6bc1f21d.
func nativeRPMTransactionPackageTriggerMatches(name string, plan *nativePayloadObservationInputs) (bool, error) {
	if plan == nil || plan.Format != packageFormatRPM {
		return false, errors.New("RPM package trigger matching lacks both authenticated package names")
	}
	sourceName, sourceErr := nativeRPMManifestPackageName("source", plan.Source.Version, plan.Source.Artifact)
	candidateName, candidateErr := nativeRPMManifestPackageName("candidate", plan.Candidate.Version, plan.Candidate.Artifact)
	if sourceErr != nil || candidateErr != nil || sourceName != plan.PackageName || candidateName != plan.PackageName {
		return false, errors.Join(errors.New("RPM package trigger matching lacks both authenticated package names"), sourceErr, candidateErr)
	}
	// Refuse ambiguous input instead of normalizing native byte strings.
	if len(name) == 0 || len(name) > 512 {
		return false, errors.New("installed RPM package trigger name is ambiguous")
	}
	for _, b := range []byte(name) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '+' || b == '.' || b == '-') {
			return false, errors.New("installed RPM package trigger name is ambiguous")
		}
	}
	return name == plan.PackageName, nil
}
