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

// Exact maintained recovery hook bytes, independent of the test working path.
const apkDebtTestRecoveryHook = `#!/bin/sh
# APK package script failures do not veto removal. Preserve a verified private
# recovery payload before any native transaction can remove its executables.
# Fresh launcher completion consumes only previously staged intent after APK
# commits its database. Neither operation activates host policy.
case "${1:-}" in
    pre-commit)
        exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
            /opt/syswarden/bin/syswarden-cli prepare-package-removal --retain-apk-payload
        ;;
    post-commit)
        # Native erase may remove the CLI before this hook. Absence grants no
        # completion and clears no pending launcher or removal evidence.
        [ ! -L /opt/syswarden/bin/syswarden-cli ] || exit 1
        [ -e /opt/syswarden/bin/syswarden-cli ] || exit 0
        exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
            /opt/syswarden/bin/syswarden-cli internal-apk-launchers --complete-fresh
        ;;
    *) exit 1 ;;
esac
`

// Exact already-recognized historical hook. Its pre-commit command is unchanged.
const apkDebtTestHistoricalRecoveryHook = `#!/bin/sh
# APK package script failures do not veto removal. Preserve a verified private
# recovery payload before any native transaction can remove its executables.
# This hook does not inspect or change the transaction plan or host policy.
case "${1:-}" in
    pre-commit)
        exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
            /opt/syswarden/bin/syswarden-cli prepare-package-removal --retain-apk-payload
        ;;
    post-commit) exit 0 ;;
    *) exit 1 ;;
esac
`

func apkDebtRecoveryTestRead[T any](t *testing.T, path, name string) T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var value T
	if err := nativeDebtJSON(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// Keep all downstream hashes current. Refusals must follow from typed proof
// semantics, not merely an old receipt digest or noncanonical JSON encoding.
func apkDebtRecoveryTestRewrite[T any](t *testing.T, path, name string, mutate func(*T)) {
	t.Helper()
	old, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	value := apkDebtRecoveryTestRead[T](t, path, name)
	mutate(&value)
	raw := apkDebtTestJSON(t, value)
	if bytes.Equal(old, raw) {
		t.Fatal("recovery observation mutation did not change its record")
	}
	apkDebtTestWrite(t, path, name, raw)
	queue := [][2]string{{nativeDebtDigest(old), nativeDebtDigest(raw)}}
	for len(queue) != 0 {
		pair := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			name := entry.Name()
			before, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			after := bytes.ReplaceAll(before, []byte(pair[0]), []byte(pair[1]))
			if !bytes.Equal(before, after) {
				apkDebtTestWrite(t, path, name, after)
				queue = append(queue, [2]string{nativeDebtDigest(before), nativeDebtDigest(after)})
			}
		}
	}
}

func TestAPKDebtRecoveryPreCommitPositiveAndLegacy(t *testing.T) {
	if nativeDebtDigest([]byte(apkDebtTestHistoricalRecoveryHook)) != apkDebtHistoricalRecoveryHookSHA256 {
		t.Fatal("historical hook fixture differs from recognized bytes")
	}
	for _, required := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy-historical-hook", true: "v2-historical-hook"}[required], func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommitWithHook(t, false, false, required, apkDebtTestHistoricalRecoveryHook)
			if err := apkDebtTestVerify(t, path, digest); err != nil {
				t.Fatal(err)
			}
		})
	}
	if nativeDebtDigest([]byte(apkDebtTestRecoveryHook)) != apkDebtRecoveryHookSHA256 {
		t.Fatal("recovery hook fixture does not match the compiled source contract")
	}
	for _, tc := range []struct {
		name                                    string
		historical, publication, required, hook bool
	}{
		{"ordinary-required", false, false, true, true},
		{"historical-required", true, true, true, true},
		{"legacy-without-hook", false, false, false, false},
		{"legacy-with-current-hook", false, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, tc.historical, tc.publication, tc.required, tc.hook)
			if err := apkDebtTestVerify(t, path, digest); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAPKDebtRecoveryPreCommitRejectsSemanticObservationChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*apkDebtNativeResultRecord)
		want   string
	}{
		{"missing", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit = nil }, "omits its required"},
		{"phase", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Request.Phase = "pre-commit" }, "differs from its exact"},
		{"status", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Request.Status = "accepted" }, "differs from its exact"},
		{"schema", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Request.Schema = "foreign/v1" }, "differs from its exact"},
		{"plan", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.Request.PlanSHA256 = strings.Repeat("a", 64)
		}, "differs from its exact"},
		{"handoff", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.Request.HandoffSHA256 = strings.Repeat("a", 64)
		}, "differs from its exact"},
		{"database", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.DatabaseSHA256 = strings.Repeat("a", 64)
		}, "differs from its exact"},
		{"native-pid", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Native.PID++ }, "differs from its exact"},
		{"native-start", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Native.Start++ }, "differs from its exact"},
		{"native-executable", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.Native.Executable.Identity.Inode++
		}, "differs from its exact"},
		{"helper-init", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Helper.PID = 1 }, "differs from its exact"},
		{"helper-parent", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Helper.ParentPID++ }, "differs from its exact"},
		{"helper-start", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit.Acknowledgment.Helper.Start = 0 }, "differs from its exact"},
		{"helper-inode", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.Helper.Executable.Identity.Inode++
		}, "differs from its exact"},
		{"helper-mode", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.Helper.Executable.Identity.Mode ^= 0100
		}, "differs from its exact"},
		{"helper-digest", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.Acknowledgment.Helper.Executable.SHA256 = strings.Repeat("a", 64)
		}, "differs from its exact"},
		{"receipt-digest", func(r *apkDebtNativeResultRecord) {
			r.RecoveryPreCommit.OriginalRuntimeSHA256 = strings.Repeat("a", 64)
		}, "retained receipt digest changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
			apkDebtRecoveryTestRewrite(t, path, "native-result.json", tc.change)
			if err := apkDebtTestVerify(t, path, digest); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wrong semantic refusal: %v", err)
			}
		})
	}
}

func TestAPKDebtRecoveryPreCommitRequirementAndTransitionSeparation(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(map[bool]string{false: "unexpected-required", true: "dropped-required"}[required], func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, required, true)
			apkDebtRecoveryTestRewrite(t, path, "native-handoff.json", func(h *apkDebtNativeHandoffRecord) { h.RecoveryPreCommitRequired = !required })
			if err := apkDebtTestVerify(t, path, digest); err == nil || !strings.Contains(err.Error(), "requirement differs") {
				t.Fatalf("wrong flag refusal: %v", err)
			}
		})
	}
	t.Run("unexpected-observation", func(t *testing.T) {
		path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, false, true)
		apkDebtRecoveryTestRewrite(t, path, "native-result.json", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit = &apkDebtRecoveryPreCommitObservation{} })
		if err := apkDebtTestVerify(t, path, digest); err == nil || !strings.Contains(err.Error(), "unexpected recovery pre-commit") {
			t.Fatalf("wrong unexpected observation refusal: %v", err)
		}
	})
	t.Run("v2-both-flags-and-observation-dropped", func(t *testing.T) {
		path, _ := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
		apkDebtRecoveryTestRewrite(t, path, "execution-plan.json", func(p *apkDebtExecutionPlan) { p.RecoveryPreCommitRequired = false })
		apkDebtRecoveryTestRewrite(t, path, "native-handoff.json", func(h *apkDebtNativeHandoffRecord) { h.RecoveryPreCommitRequired = false })
		apkDebtRecoveryTestRewrite(t, path, "native-result.json", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit = nil })
		plan := apkDebtRecoveryTestRead[apkDebtExecutionPlan](t, path, "execution-plan.json")
		if err := apkDebtTestVerify(t, path, apkDebtJSONDigest(plan)); err == nil || !strings.Contains(err.Error(), "requirement differs from exact source hooks") {
			t.Fatalf("v2 obligation downgrade was not refused: %v", err)
		}
	})
	t.Run("v2-historical-both-flags-and-observation-dropped", func(t *testing.T) {
		path, _ := apkDebtTestFixtureRecoveryPreCommitWithHook(t, false, false, true, apkDebtTestHistoricalRecoveryHook)
		apkDebtRecoveryTestRewrite(t, path, "execution-plan.json", func(p *apkDebtExecutionPlan) { p.RecoveryPreCommitRequired = false })
		apkDebtRecoveryTestRewrite(t, path, "native-handoff.json", func(h *apkDebtNativeHandoffRecord) { h.RecoveryPreCommitRequired = false })
		apkDebtRecoveryTestRewrite(t, path, "native-result.json", func(r *apkDebtNativeResultRecord) { r.RecoveryPreCommit = nil })
		plan := apkDebtRecoveryTestRead[apkDebtExecutionPlan](t, path, "execution-plan.json")
		if err := apkDebtTestVerify(t, path, apkDebtJSONDigest(plan)); err == nil || !strings.Contains(err.Error(), "requirement differs from exact source hooks") {
			t.Fatalf("historical hook v2 downgrade was not refused: %v", err)
		}
	})
	t.Run("legacy-cannot-add-required-proof", func(t *testing.T) {
		path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
		apkDebtRecoveryTestRewrite(t, path, "native-handoff.json", func(h *apkDebtNativeHandoffRecord) { h.Schema = apkDebtHandoffSchema })
		if err := apkDebtTestVerify(t, path, digest); err == nil || !strings.Contains(err.Error(), "legacy APK handoff") {
			t.Fatalf("legacy prospective fields were not refused: %v", err)
		}
	})
	t.Run("v2-without-source-hook", func(t *testing.T) {
		path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, false, false)
		apkDebtRecoveryTestRewrite(t, path, "native-handoff.json", func(h *apkDebtNativeHandoffRecord) { h.Schema = apkDebtRecoveryHandoffSchemaV2 })
		if err := apkDebtTestVerify(t, path, digest); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unapproved-required-plan-is-review-only", func(t *testing.T) {
		path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() != "execution-plan.json" {
				if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := apkDebtTestVerify(t, path, digest); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unknown-handoff-schema", func(t *testing.T) {
		path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
		apkDebtRecoveryTestRewrite(t, path, "native-handoff.json", func(h *apkDebtNativeHandoffRecord) { h.Schema = "foreign/v1" })
		if err := apkDebtTestVerify(t, path, digest); err == nil || !strings.Contains(err.Error(), "handoff schema is unknown") {
			t.Fatalf("unknown schema accepted: %v", err)
		}
	})
	for _, phase := range []string{"pre-commit", "pre-upgrade", "post-upgrade", "post-commit"} {
		t.Run(phase, func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
			if err := os.Remove(filepath.Join(path, "native-hook-"+phase+".json")); err != nil {
				t.Fatal(err)
			}
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("recovery observation substituted for authoritative transition")
			}
		})
	}
}

func TestAPKDebtRecoveryPreCommitRejectsChangedSourceProposal(t *testing.T) {
	path, _ := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
	original := apkDebtRecoveryTestRead[apkDebtExecutionPlan](t, path, "execution-plan.json")
	for _, tc := range []struct {
		name   string
		change func(*apkDebtNativeHookProposal)
	}{
		{"missing", func(h *apkDebtNativeHookProposal) { h.Entries = h.Entries[:1] }},
		{"duplicate", func(h *apkDebtNativeHookProposal) { h.Entries = append(h.Entries, h.Entries[1]) }},
		{"absent", func(h *apkDebtNativeHookProposal) { h.Entries[1].Absent = true }},
		{"path", func(h *apkDebtNativeHookProposal) { h.Entries[1].Path = "etc/apk/commit_hooks.d/foreign" }},
		{"content", func(h *apkDebtNativeHookProposal) {
			h.Entries[1].Content = []byte("foreign\n")
			h.Entries[1].Identity.Size = 8
		}},
		{"symlink", func(h *apkDebtNativeHookProposal) { h.Entries[1].LinkTarget = "foreign" }},
		{"owner", func(h *apkDebtNativeHookProposal) { h.Entries[1].Identity.UID = 1 }},
		{"hardlink", func(h *apkDebtNativeHookProposal) { h.Entries[1].Identity.Links = 2 }},
		{"mode", func(h *apkDebtNativeHookProposal) { h.Entries[1].Identity.Mode ^= 0020 }},
	} {
		t.Run("hook-"+tc.name, func(t *testing.T) {
			plan := original
			var hooks apkDebtNativeHookProposal
			if err := json.Unmarshal(plan.NativeHooks, &hooks); err != nil {
				t.Fatal(err)
			}
			tc.change(&hooks)
			plan.NativeHooks = bytes.TrimSuffix(apkDebtTestJSON(t, hooks), []byte("\n"))
			plan.NativeHooksSHA256 = apkDebtJSONDigest(hooks)
			if _, err := apkDebtRecoveryPreCommitSource(plan); err == nil {
				t.Fatal("rebound foreign hook authorized observation")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*apkDebtOriginalPayload)
	}{
		{"missing", func(p *apkDebtOriginalPayload) { p.Files = p.Files[1:] }},
		{"duplicate", func(p *apkDebtOriginalPayload) { p.Files = append(p.Files, p.Files[0]) }},
		{"path", func(p *apkDebtOriginalPayload) { p.Files[0].Path = "bin/foreign" }},
		{"mode", func(p *apkDebtOriginalPayload) { p.Files[0].Identity.Mode ^= 0020 }},
		{"owner", func(p *apkDebtOriginalPayload) { p.Files[0].Identity.UID = 1 }},
		{"hardlink", func(p *apkDebtOriginalPayload) { p.Files[0].Identity.Links = 2 }},
	} {
		t.Run("cli-"+tc.name, func(t *testing.T) {
			plan := original
			var payload apkDebtOriginalPayload
			if err := json.Unmarshal(plan.OriginalPayload, &payload); err != nil {
				t.Fatal(err)
			}
			tc.change(&payload)
			plan.OriginalPayload = bytes.TrimSuffix(apkDebtTestJSON(t, payload), []byte("\n"))
			plan.OriginalPayloadSHA256 = apkDebtJSONDigest(payload)
			if _, err := apkDebtRecoveryPreCommitSource(plan); err == nil {
				t.Fatal("rebound foreign original CLI authorized observation")
			}
		})
	}
}

func TestAPKDebtRecoveryPreCommitRequiresExactRetainedOriginal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*apkDebtOriginalRecord)
	}{
		{"schema", func(r *apkDebtOriginalRecord) { r.Schema = "foreign/v1" }},
		{"proposal", func(r *apkDebtOriginalRecord) { r.ProposalSHA256 = strings.Repeat("a", 64) }},
		{"payload", func(r *apkDebtOriginalRecord) { r.PayloadSHA256 = strings.Repeat("a", 64) }},
		{"recovery-authority", func(r *apkDebtOriginalRecord) { r.RecoveryAuthorized = true }},
		{"member", func(r *apkDebtOriginalRecord) { r.Files = r.Files[1:] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
			apkDebtRecoveryTestRewrite(t, path, "original-runtime.json", tc.change)
			if err := apkDebtTestVerify(t, path, digest); err == nil || !strings.Contains(err.Error(), "original retained receipt differs") {
				t.Fatalf("wrong retained receipt refusal: %v", err)
			}
		})
	}
	for _, name := range []string{"original-runtime.json", "original-runtime/bin/syswarden-cli"} {
		t.Run("missing-"+name, func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
			if err := os.Remove(filepath.Join(path, name)); err != nil {
				t.Fatal(err)
			}
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("missing original evidence authorized observation")
			}
		})
	}
	t.Run("final-subtree-sweep", func(t *testing.T) {
		path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, true, true)
		root, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		calls := 0
		err = verifyAPKDebtExecutionUsing(root, digest, uint32(os.Geteuid()), uint32(os.Getegid()), func() { // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			calls++
			if calls == 2 {
				if err := os.WriteFile(filepath.Join(path, "original-runtime/bin/syswarden-cli"), []byte("changed retained source\n"), 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
		})
		if calls != 2 || err == nil || !strings.Contains(err.Error(), "retained original named leaf changed") {
			t.Fatalf("final subtree was not independently checked: calls=%d err=%v", calls, err)
		}
	})
}

// Synthetic terminal records exercise the same post-recovery debt consumer used
// by both executables. The evidence names are explicit rather than copied from
// the implementation, so the current writer's additional record is causal.
func apkDebtTestRecoveryApproval(t *testing.T, path string, required bool) apkDebtInactiveRecoveryReview {
	t.Helper()
	plan := apkDebtRecoveryTestRead[apkDebtExecutionPlan](t, path, "execution-plan.json")
	if plan.RecoveryPreCommitRequired != required {
		t.Fatal("fixture recovery obligation differs from the requested scope")
	}
	names := strings.Fields("execution-plan.json execution-approval.json armed.json native-started.json observed.json completed.json resources-closed.json post-attestation.json native-handoff.json native-result.json native-output.txt native-child.json native-hook-pre-commit.json native-hook-pre-upgrade.json native-hook-post-upgrade.json native-hook-post-commit.json native-post-commit-database.txt")
	if required {
		names = append(names, "original-runtime.json")
	}
	evidence := make(map[string]string, len(names))
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		evidence[name] = nativeDebtDigest(raw)
	}
	return apkDebtInactiveRecoveryReview{
		Schema: "syswarden-apk-active-recovery/v1", ExecutionSHA256: evidence["execution-plan.json"],
		PreparationSHA256: plan.PreparationSHA256, EffectSHA256: plan.EffectPlanSHA256,
		Evidence: evidence, Action: "finalize-witnessed-active-payload-result-with-runtime-activation-pending",
	}
}

func apkDebtTestPublishRecoveryApproval(t *testing.T, path string, review apkDebtInactiveRecoveryReview) {
	t.Helper()
	raw := apkDebtTestJSON(t, review)
	apkDebtTestWrite(t, path, "active-recovery-approval.json", raw)
	apkDebtRecoveryTestRewrite(t, path, "terminal-closed.json", func(closed *apkDebtTerminalClosureRecord) {
		closed.RecoveryApprovalSHA256 = nativeDebtDigest(raw)
	})
}

func TestAPKDebtRecoveryApprovalCurrentAndLegacyMembership(t *testing.T) {
	for _, tc := range []struct {
		name     string
		required bool
		count    int
	}{{"legacy", false, 17}, {"current", true, 18}} {
		t.Run(tc.name, func(t *testing.T) {
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, tc.required, tc.required)
			review := apkDebtTestRecoveryApproval(t, path, tc.required)
			if len(review.Evidence) != tc.count {
				t.Fatal("fixture evidence membership changed")
			}
			apkDebtTestPublishRecoveryApproval(t, path, review)
			if err := apkDebtTestVerify(t, path, digest); err != nil {
				t.Fatal("recovered terminal approval was rejected", err)
			}
		})
	}
}

func TestAPKDebtRecoveryApprovalRejectsUnboundOriginalRuntime(t *testing.T) {
	for _, kind := range []string{"missing-entry", "unknown-entry", "same-count-substitution", "wrong-digest", "missing-file", "changed-original-proposal", "legacy-extra"} {
		t.Run(kind, func(t *testing.T) {
			required := kind != "legacy-extra"
			path, digest := apkDebtTestFixtureRecoveryPreCommit(t, false, false, required, required)
			review := apkDebtTestRecoveryApproval(t, path, required)
			switch kind {
			case "missing-entry":
				delete(review.Evidence, "original-runtime.json")
			case "unknown-entry":
				review.Evidence["foreign.json"] = strings.Repeat("f", 64)
			case "same-count-substitution":
				delete(review.Evidence, "original-runtime.json")
				review.Evidence["foreign.json"] = strings.Repeat("f", 64)
			case "wrong-digest":
				review.Evidence["original-runtime.json"] = strings.Repeat("f", 64)
			case "missing-file":
				if err := os.Remove(filepath.Join(path, "original-runtime.json")); err != nil {
					t.Fatal(err)
				}
			case "changed-original-proposal":
				apkDebtRecoveryTestRewrite(t, path, "original-runtime.json", func(record *apkDebtOriginalRecord) {
					record.ProposalSHA256 = strings.Repeat("f", 64)
				})
				raw, err := os.ReadFile(filepath.Join(path, "original-runtime.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				review.Evidence["original-runtime.json"] = nativeDebtDigest(raw)
				result := apkDebtRecoveryTestRead[apkDebtNativeResultRecord](t, path, "native-result.json")
				if result.RecoveryPreCommit == nil || result.RecoveryPreCommit.OriginalRuntimeSHA256 != nativeDebtDigest(raw) {
					t.Fatal("existing fixture helper did not rebind the changed original record")
				}
				raw, err = os.ReadFile(filepath.Join(path, "native-result.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				review.Evidence["native-result.json"] = nativeDebtDigest(raw)
			case "legacy-extra":
				raw := []byte("inert unrequested runtime record\n")
				apkDebtTestWrite(t, path, "original-runtime.json", raw)
				review.Evidence["original-runtime.json"] = nativeDebtDigest(raw)
			}
			apkDebtTestPublishRecoveryApproval(t, path, review)
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("unbound recovery evidence reopened the mutation boundary")
			}
		})
	}
}
