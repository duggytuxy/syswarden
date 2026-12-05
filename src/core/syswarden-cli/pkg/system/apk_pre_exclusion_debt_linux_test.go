//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func apkPreExclusionClosureFixture(t *testing.T, retire bool) (*pinnedServiceDirectory, string) {
	t.Helper()
	open := func() *pinnedServiceDirectory {
		directory, err := openExistingPinnedServiceDirectory(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = closeAPKExecutionDirectory(directory) })
		return directory
	}
	_, parent, hooks := open(), open(), open()
	host, execution, proposal, proposalSHA := originalRuntimeFixture(t, false)
	journal, err := openExistingPinnedServiceDirectory(execution)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeAPKExecutionDirectory(journal) })
	retained, err := retainAPKOriginalPayloadAt(t.Context(), host, execution, proposal, proposalSHA)
	if err != nil {
		t.Fatal(err)
	}
	if err := retained.Close(); err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) []byte {
		raw, err := apkExecutionJSON(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAPKTransitionBytes(journal, name, raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	helper := []byte("retained candidate fixture\n")
	if err := os.WriteFile(filepath.Join(journal.file.Name(), apkExecutionHelper), helper, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	info, err := journal.root.Stat(apkExecutionHelper)
	if err != nil {
		t.Fatal(err)
	}
	helperIdentity := nativeActivationRuntimeFile{apkTransitionStat(info.Sys().(*syscall.Stat_t)), apkTransitionDigest(helper)}
	// The reviewed source is a root-owned native installation. Retained test
	// copies still carry their real unprivileged descriptor identities.
	for index := range proposal.Files {
		proposal.Files[index].Identity.UID = 0
		proposal.Files[index].Identity.GID = 0
	}
	proposalRaw, err := apkExecutionJSON(proposal)
	if err != nil {
		t.Fatal(err)
	}
	proposalSHA = apkTransitionDigest(proposalRaw)
	receiptRaw, err := readAPKTransitionBytes(journal, "original-runtime.json", 65536)
	if err != nil {
		t.Fatal(err)
	}
	var receipt apkOriginalPayloadRecord
	if err := decodeAPKTransitionJSON(receiptRaw, &receipt); err != nil {
		t.Fatal(err)
	}
	receipt.ProposalSHA256 = proposalSHA
	receiptRaw, err = apkExecutionJSON(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(execution, "original-runtime.json"), receiptRaw, 0600); err != nil {
		t.Fatal(err)
	}
	plan, effects, _, _, _ := apkHistoricalFenceFixture(t)
	plan.OriginalPayload, plan.OriginalPayloadSHA256 = proposal, proposalSHA
	original, err := apkHistoricalOriginalCLI(plan)
	if err != nil {
		t.Fatal(err)
	}
	effects.Installed.CLI = original
	plan.CandidateCLISHA256 = helperIdentity.SHA256
	plan.PreparationSHA256 = strings.Repeat("b", 64)
	plan.EffectPlanSHA256 = strings.Repeat("c", 64)
	hookInfo, err := hooks.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	plan.NativeHooks = &apkNativeHookProposal{Entries: []apkTransitionHostEntry{{Path: apkTransitionGateDirectory, Identity: apkTransitionStat(hookInfo.Sys().(*syscall.Stat_t))}}}
	planRaw := write("execution-plan.json", plan)
	digest := apkTransitionDigest(planRaw)
	approvalRaw := write("execution-approval.json", apkExecutionApproval{apkExecutionSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256})
	body, err := apkTransitionGateBytes(digest)
	if err != nil {
		t.Fatal(err)
	}
	active, err := stageAPKAnonymousGate(t.Context(), parent, "active-hook", body, 0700)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = active.Close() })
	hook, err := stageAPKAnonymousGate(t.Context(), hooks, apkTransitionGateName, body, 0755)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hook.Close() })
	publication := apkGatePublicationIntent{Schema: apkGatePublicationSchema, PlanSHA256: digest, ApprovalSHA256: apkTransitionDigest(approvalRaw), Helper: helperIdentity, Coordinator: apkNativeProcess{PID: 9999, ParentPID: 1, Start: 1, Executable: helperIdentity}, Dispatcher: active.publication, Hook: hook.publication}
	publicationRaw := write("native-gate-publication.json", publication)
	publicationSHA := apkTransitionDigest(publicationRaw)
	write("native-gate-intent.json", struct {
		PlanSHA256 string `json:"plan_sha256"`
		BodySHA256 string `json:"body_sha256"`
	}{digest, apkTransitionDigest(body)})
	evidence, err := apkPreExclusionEvidence(journal)
	if err != nil {
		t.Fatal(err)
	}
	identityCustody, err := captureAPKRecoveryJournal(t.Context(), journal, false)
	if err != nil {
		t.Fatal(err)
	}
	identities := identityCustody.EvidenceIdentities()
	if err := identityCustody.Close(); err != nil {
		t.Fatal(err)
	}
	reviewRaw := write("pre-exclusion-approval.json", apkPreExclusionReview{apkGatePublicationSchema, digest, plan.PreparationSHA256, apkPreExclusionAction, effects.Installed.CLI, evidence, identities})
	for _, entry := range []struct {
		stage  *apkAnonymousGate
		parent *pinnedServiceDirectory
		mode   os.FileMode
	}{{active, parent, 0700}, {hook, hooks, 0755}} {
		if retire {
			if _, err := entry.stage.Publish(t.Context(), journal, publicationSHA); err != nil {
				t.Fatal(err)
			}
		}
		if err := retireAPKPreExclusionGate(t.Context(), entry.parent, journal, entry.stage.publication, publicationSHA, entry.mode, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		retired, absent, err := apkPreExclusionGateRecordNames(entry.stage.publication.Name)
		if err != nil {
			t.Fatal(err)
		}
		name := absent
		if retire {
			name = retired
		}
		raw, err := readAPKTransitionBytes(journal, name, 16384)
		if err != nil {
			t.Fatal(err)
		}
		evidence[name] = apkTransitionDigest(raw)
	}
	evidence["pre-exclusion-approval.json"] = apkTransitionDigest(reviewRaw)
	write("pre-exclusion-closed.json", nativeUpdateSourceRestorationClosed{apkGatePublicationSchema, digest, apkPreExclusionAction, evidence})
	return journal, digest
}

func TestAPKPreExclusionClosureRequiresExactNoEffectOutcomes(t *testing.T) {
	for _, retired := range []bool{false, true} {
		t.Run(map[bool]string{false: "unpublished", true: "published-and-retired"}[retired], func(t *testing.T) {
			directory, digest := apkPreExclusionClosureFixture(t, retired)
			if err := validateAPKPreExclusionClosure(directory, digest); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory.file.Name(), "source-fence-intent.json"), []byte("retained unexpected source effect\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := validateAPKPreExclusionClosure(directory, digest); err == nil {
				t.Fatal("source exclusion admitted as an unchanged source recovery")
			}
		})
	}
}

func TestAPKPreExclusionClosureRejectsRehashedUnrelatedGateAbsence(t *testing.T) {
	directory, digest := apkPreExclusionClosureFixture(t, false)
	name := "pre-exclusion-absent-gate.json"
	raw, err := readAPKTransitionBytes(directory, name, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var absent apkPreExclusionAbsentGate
	if err := decodeAPKTransitionJSON(raw, &absent); err != nil {
		t.Fatal(err)
	}
	absent.PublicationSHA256 = strings.Repeat("e", 64)
	raw, err = apkExecutionJSON(absent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory.file.Name(), name), raw, 0600); err != nil {
		t.Fatal(err)
	}
	closedRaw, err := readAPKTransitionBytes(directory, "pre-exclusion-closed.json", 32768)
	if err != nil {
		t.Fatal(err)
	}
	var closed nativeUpdateSourceRestorationClosed
	if err := decodeAPKTransitionJSON(closedRaw, &closed); err != nil {
		t.Fatal(err)
	}
	closed.Records[name] = apkTransitionDigest(raw)
	closedRaw, err = apkExecutionJSON(closed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory.file.Name(), "pre-exclusion-closed.json"), closedRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateAPKPreExclusionClosure(directory, digest); err == nil {
		t.Fatal("a rehashed foreign publication absence admitted runtime activation")
	}
}

func TestAPKPreExclusionClosurePinsSeparateReviewAndOriginalSubtree(t *testing.T) {
	for _, name := range []string{"execution-plan.json", "native-gate-publication.json", "original-runtime.json", "original-runtime/bin/syswarden-cli"} {
		t.Run(name, func(t *testing.T) {
			directory, digest := apkPreExclusionClosureFixture(t, false)
			target := filepath.Join(directory.file.Name(), name)
			raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			replacement := filepath.Join(t.TempDir(), "replacement")
			if err := os.WriteFile(replacement, raw, info.Mode().Perm()); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				t.Fatal(err)
			}
			if err := os.Rename(replacement, target); err != nil {
				t.Fatal(err)
			}
			if err := validateAPKPreExclusionClosure(directory, digest); err == nil {
				t.Fatal("same-byte replacement reused earlier recovery authority")
			}
		})
	}
}
