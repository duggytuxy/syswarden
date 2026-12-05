//go:build linux

package system

// The legacy mode is deliberately unchanged. A missing approval in a v1
// record is invalid, never an implicit request to preserve an inactive host.
const apkInactivePreservationMode = "inactive-preservation-v1"
const apkInactivePreparationSchema = "syswarden-apk-transition-preparation/v2"
const nativeInactiveBindingSchema = "syswarden-native-activation-binding-v2"
const apkActivePreservationMode = "active-payload-preservation-v1"
const apkActivePreparationSchema = "syswarden-apk-transition-preparation/v3"
const nativeActiveBindingSchema = "syswarden-native-activation-binding-v3"

func (policy apkTransitionPolicyBinding) activePreservation() bool {
	return policy.LifecycleMode == apkActivePreservationMode
}

func (policy apkTransitionPolicyBinding) preservation() bool {
	return policy.inactive() || policy.activePreservation()
}

func (policy apkTransitionPolicyBinding) custodySHA256() string {
	if policy.activePreservation() {
		return policy.AppliedWitnessSHA256
	}
	return policy.AbsenceSHA256
}

func (policy apkTransitionPolicyBinding) inactive() bool {
	return policy.LifecycleMode == apkInactivePreservationMode
}

func (policy apkTransitionPolicyBinding) valid() bool {
	if !validSHA256(policy.PolicySHA256) || !validSHA256(policy.HostSHA256) {
		return false
	}
	switch policy.LifecycleMode {
	case "":
		return validSHA256(policy.ApprovalSHA256) && policy.AbsenceSHA256 == "" && policy.AppliedWitnessSHA256 == ""
	case apkInactivePreservationMode:
		return policy.ApprovalSHA256 == "" && validSHA256(policy.AbsenceSHA256) && policy.AppliedWitnessSHA256 == ""
	case apkActivePreservationMode:
		return validSHA256(policy.ApprovalSHA256) && policy.AbsenceSHA256 == "" && validSHA256(policy.AppliedWitnessSHA256)
	default:
		return false
	}
}

func (policy apkTransitionPolicyBinding) preparationSchema() string {
	if policy.activePreservation() {
		return apkActivePreparationSchema
	}
	if policy.inactive() {
		return apkInactivePreparationSchema
	}
	return apkTransitionSchema
}

func (policy apkTransitionPolicyBinding) effectSchema() string {
	if policy.activePreservation() {
		return nativeActiveBindingSchema
	}
	if policy.inactive() {
		return nativeInactiveBindingSchema
	}
	return nativeActivationBindingSchema
}

func (plan nativeActivationBindingPlan) validPublicationBinding(candidate NativeActivationCandidate) bool {
	if !plan.RuntimePolicy.valid() || plan.Schema != plan.RuntimePolicy.effectSchema() {
		return false
	}
	if plan.RuntimePolicy.activePreservation() {
		if !plan.ActiveProtection.valid() || plan.ActiveProtection.HostSHA256 != plan.HostObservationSHA256 || plan.ActiveProtection.Core.Executable != plan.Installed.Core || plan.ActiveProtection.Core.Executable.Identity.Links != 1 || !plan.RuntimeActivationPending {
			return false
		}
	} else if plan.ActiveProtection != nil || plan.RuntimeActivationPending {
		return false
	}
	if plan.RuntimePolicy.preservation() {
		if plan.Format != packageFormatAPK || !candidate.publicationExclusion() {
			return false
		}
		if plan.HistoricalSource != nil {
			return plan.HistoricalSource.valid(plan)
		}
		// Match the actual retained source descriptor generation. An earlier
		// publication-capable runtime never acquires the candidate's approval
		// schema implicitly, and replacement bytes cannot rebase this proof.
		if !validSHA256(plan.SourcePublicationSHA256) {
			return false
		}
		for _, descriptor := range []nativeActivationDescriptor{
			nativeActivationPublicationV2DescriptorFor(plan.Installed.CLI.SHA256, plan.Installed.Core.SHA256),
			nativeActivationExecutableV3DescriptorFor(plan.Installed.CLI.SHA256, plan.Installed.Core.SHA256),
			nativeActivationDescriptorFor(plan.Installed.CLI.SHA256, plan.Installed.Core.SHA256),
		} {
			raw, err := canonicalNativeActivationDescriptor(descriptor)
			if err != nil {
				return false
			}
			source, err := parseNativeActivationDescriptor(raw)
			if err == nil && source.publicationExclusion() && source.SHA256() == plan.SourcePublicationSHA256 {
				return true
			}
		}
		return false
	}
	return plan.SourcePublicationSHA256 == "" && plan.HistoricalSource == nil
}
