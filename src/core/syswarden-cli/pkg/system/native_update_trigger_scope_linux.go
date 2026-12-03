//go:build linux

package system

import "strings"

// Removal-side triggers can match retired source-only paths. Candidate inventory
// alone does not bound the effects of a native upgrade transaction.
func nativeUpdateTransactionTriggerMatches(trigger string, plan *nativeUpdatePreparation) (bool, error) {
	return nativeUpdateTransactionTriggerMatchesInputs(trigger, nativeObservationInputsForUpdate(plan))
}

func nativeUpdateTransactionTriggerMatchesInputs(trigger string, plan *nativePayloadObservationInputs) (bool, error) {
	for _, archive := range []nativeUpdateArchive{plan.Source.Archive, plan.Candidate.Archive} {
		matches, err := nativeUpdateTriggerMatches(trigger, archive)
		if err != nil || matches {
			return matches, err
		}
		if plan.Format == packageFormatRPM {
			// RPM file triggers are documented as path-prefix matches. Conservatively
			// refuse lexical prefix overlaps as well as complete directory components;
			// a parser boundary must never hide a possible foreign script invocation.
			for _, member := range archive.Members {
				if strings.HasPrefix("/"+member.Path, trigger) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}
