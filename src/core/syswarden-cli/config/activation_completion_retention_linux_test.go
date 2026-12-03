//go:build linux

package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func retentionFixture(t *testing.T, policy *ActivationPolicy, request ActivationApprovalRequest) (activationRetentionPlan, ActivationApprovalRequest) {
	t.Helper()
	host, err := policy.HostSHA256()
	if err != nil {
		t.Fatal(err)
	}
	request.CoreExecutableSHA256 = strings.Repeat("c", 64)
	decision := LegacyCompletionDecision{
		Disposition: "retain-operator", GenerationSHA256: strings.Repeat("a", 64),
		DirectorySHA256: strings.Repeat("b", 64), OwnershipSHA256: strings.Repeat("d", 64),
	}
	plan := activationRetentionPlan{
		CoreExecutableSHA256: request.CoreExecutableSHA256, Schema: "syswarden-command-activation-plan-v2", Operation: "install",
		HostSHA256: host, PolicySHA256: policy.Review().Digest, PreviousApprovalSHA256: request.PreviousApprovalSHA256,
		ObservationSHA256: strings.Repeat("1", 64), SSHConnectionSHA256: strings.Repeat("2", 64), SSHClientSHA256: strings.Repeat("3", 64),
		LegacyCompletion: &decision,
	}
	request.LegacyCompletionRetention = &decision
	return plan, retentionRequest(t, plan, request)
}

func retentionRequest(t *testing.T, plan activationRetentionPlan, request ActivationApprovalRequest) ActivationApprovalRequest {
	t.Helper()
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	request.LegacyCompletionPlan = raw
	request.PlanSHA256 = activationDigest(raw)
	request.ApprovedPlanSHA256 = request.PlanSHA256
	return request
}

func TestAppliedCompletionRetentionRequiresCurrentMatchingAuthority(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	plan, request := retentionFixture(t, policy, request)
	decision := *plan.LegacyCompletion
	verify := func(want LegacyCompletionDecision) error {
		return verifyAppliedCompletionPreservationAt(t.Context(), store, policy.root, want)
	}
	if retained, err := appliedCompletionPreservationAt(t.Context(), store, policy.root); err != nil || retained != nil {
		t.Fatal("absence of a declaration prevented ordinary operation", err)
	}
	if err := verify(decision); err == nil {
		t.Fatal("absent approval authorized retention")
	}
	approval := approveActivationFixture(t, policy, store, request)
	if err := verify(decision); err == nil {
		t.Fatal("approval without application authorized retention")
	}
	if err := approval.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := verify(decision); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*LegacyCompletionDecision){
		func(d *LegacyCompletionDecision) { d.GenerationSHA256 = d.OwnershipSHA256 },
		func(d *LegacyCompletionDecision) { d.DirectorySHA256 = d.OwnershipSHA256 },
		func(d *LegacyCompletionDecision) { d.OwnershipSHA256 = d.DirectorySHA256 },
		func(d *LegacyCompletionDecision) { d.Disposition = "preserve" },
	} {
		other := decision
		mutate(&other)
		if err := verify(other); err == nil {
			t.Fatal("different external observation authorized retention")
		}
	}
	if err := verifyAppliedCompletionPreservationAt(t.Context(), store, "/elsewhere", decision); err == nil {
		t.Fatal("other configuration scope authorized retention")
	}
	if err := os.WriteFile(filepath.Join(policy.root, "modules", "99-user.toml"), []byte("# changed after application\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify(decision); err == nil {
		t.Fatal("changed policy inputs authorized retention")
	}
}

func TestAppliedCompletionRetentionSupersession(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	plan, request := retentionFixture(t, policy, request)
	original := *plan.LegacyCompletion
	pending := approveActivationFixture(t, policy, store, request)
	for _, alreadyApplied := range []bool{false, true} {
		if alreadyApplied {
			if err := pending.MarkApplied(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		drop := ActivationApprovalRequest{Operation: "reload", PreviousApprovalSHA256: pending.Review().SHA256,
			PlanSHA256: strings.Repeat("9", 64), ApprovedPlanSHA256: strings.Repeat("9", 64)}
		if _, err := policy.approveAt(t.Context(), store, drop, func() error { return nil }); err == nil {
			t.Fatal("publication silently dropped the current retention")
		}
		current, err := policy.verifyApprovedAt(t.Context(), store)
		if err != nil || current.Review().SHA256 != pending.Review().SHA256 || current.Review().Applied != alreadyApplied {
			t.Fatal("ordinary approved use or prior application state changed", err)
		}
	}
	// Deliberate replacement requires a new reviewed plan with this predecessor
	// and an independent ownership observation for the new file generation.
	plan.PreviousApprovalSHA256 = pending.Review().SHA256
	request.PreviousApprovalSHA256 = plan.PreviousApprovalSHA256
	updated := original
	updated.GenerationSHA256 = strings.Repeat("4", 64)
	updated.OwnershipSHA256 = strings.Repeat("5", 64)
	plan.LegacyCompletion = &updated
	request.LegacyCompletionRetention = &updated
	request = retentionRequest(t, plan, request)
	replacement := approveActivationFixture(t, policy, store, request)
	if _, err := appliedCompletionPreservationAt(t.Context(), store, policy.root); err == nil {
		t.Fatal("success of the predecessor applied the new declaration")
	}
	if err := replacement.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	now, err := appliedCompletionPreservationAt(t.Context(), store, policy.root)
	if err != nil || now == nil || *now != updated || verifyAppliedCompletionPreservationAt(t.Context(), store, policy.root, original) == nil {
		t.Fatal("updated applied declaration is not exclusive", err)
	}
}

func TestAppliedCompletionRetentionRejectsUnboundAndHistoricalRecords(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	plan, request := retentionFixture(t, policy, request)
	for _, change := range []string{"approval-digest", "missing-plan", "missing-decision", "wrong-decision", "reload", "old-schema", "foreign-host", "foreign-policy", "foreign-image", "different-predecessor", "generic", "absent-ownership", "moved", "state", "duplicate", "unknown"} {
		t.Run(change, func(t *testing.T) {
			altered, req := plan, request
			d := *plan.LegacyCompletion
			altered.LegacyCompletion = &d
			switch change {
			case "generic":
				d.Disposition = "preserve"
			case "absent-ownership":
				d.OwnershipSHA256 = ""
			case "moved":
				d.MovedSHA256 = d.GenerationSHA256
			case "state":
				d.StateSHA256 = d.GenerationSHA256
			case "old-schema":
				req.CoreExecutableSHA256 = ""
			case "reload":
				altered.Operation = "reload"
				req.Operation = "reload"
			case "foreign-host":
				altered.HostSHA256 = d.GenerationSHA256
			case "foreign-policy":
				altered.PolicySHA256 = d.GenerationSHA256
			case "foreign-image":
				altered.CoreExecutableSHA256 = d.GenerationSHA256
			case "different-predecessor":
				altered.PreviousApprovalSHA256 = d.GenerationSHA256
			}
			req = retentionRequest(t, altered, req)
			req.LegacyCompletionRetention = &d
			switch change {
			case "approval-digest":
				req.PlanSHA256 = d.GenerationSHA256
				req.ApprovedPlanSHA256 = req.PlanSHA256
			case "missing-plan":
				req.LegacyCompletionPlan = nil
			case "missing-decision":
				req.LegacyCompletionRetention = nil
			case "wrong-decision":
				d.OwnershipSHA256 = d.DirectorySHA256
			case "duplicate", "unknown":
				field := `"Operation":"install",`
				if change == "unknown" {
					field = `"Future":true,`
				}
				req.LegacyCompletionPlan = bytes.Replace(req.LegacyCompletionPlan, []byte("{"), []byte("{"+field), 1)
				req.PlanSHA256 = activationDigest(req.LegacyCompletionPlan)
				req.ApprovedPlanSHA256 = req.PlanSHA256
			}
			if _, err := policy.approvalRecord(req, store.uid); err == nil {
				t.Fatal("unbound retention accepted")
			}
		})
	}
	historical := request
	historical.LegacyCompletionPlan = nil
	historical.LegacyCompletionRetention = nil
	old := approveActivationFixture(t, policy, store, historical)
	if err := old.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppliedCompletionPreservationAt(t.Context(), store, policy.root, *plan.LegacyCompletion); err == nil {
		t.Fatal("historical record granted retention without the approved decision")
	}
	request.PreviousApprovalSHA256 = old.Review().SHA256
	_, request = retentionFixture(t, policy, request)
	newApproval := approveActivationFixture(t, policy, store, request)
	if newApproval.Review().Applied || verifyAppliedCompletionPreservationAt(t.Context(), store, policy.root, *plan.LegacyCompletion) == nil {
		t.Fatal("previous successful application supplied the missing current receipt")
	}
}
