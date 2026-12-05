//go:build linux

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeRepairDebtBindsPublicRelationsToClosedUpdate(t *testing.T) {
	for _, state := range []string{
		"closed-public", "closed-post-invoke-public", "unverified-post-invoke-cooperative", "relabeled-legacy-cooperative", "relabeled-three-script-cooperative", "missing-post-invoke-origin", "different-post-invoke-candidate", "old-repair-without-origin", "old-repair-with-public-origin",
		"unknown-repair-schema", "base-repair", "update-v1", "unknown-update-schema", "other-public-bytes", "other-source-contract",
		"missing-preparation", "missing-execution", "missing-closure", "damaged-fence", "rehashed-origin-hooks", "missing-source-script", "changed-source-script", "origin-dispatcher", "wrong-closure", "resources-as-closure", "origin-transport",
		"other-preparation", "other-execution", "other-candidate-metadata", "other-candidate-signature", "other-candidate-archive", "other-executable", "other-original",
	} {
		t.Run(state, func(t *testing.T) {
			root := t.TempDir()
			updates := filepath.Join(root, filepath.Base(nativeUpdateDebtRoot))
			repairs := filepath.Join(root, filepath.Base(nativeRepairDebtRoot))
			for _, dir := range []string{updates, repairs} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			fixture := newNativeRepairDebtFixture(t, false)
			repair := fixture.plan.Source
			repair.Schema = nativeRepairDebtSourceV2
			repair.PackageName = "syswarden"
			postInvoke := strings.Contains(state, "post-invoke") || strings.HasSuffix(state, "-cooperative")
			if postInvoke {
				nativeRepairDebtTestPostInvoke(&repair)
			}
			candidate := &repair.Origin.Artifact
			candidate.Artifact.PackageName = repair.PackageName
			candidate.Artifact.Filename = "syswarden_5.00.1_amd64.deb"
			public := *candidate
			public.Archive.Scripts = nativeRepairPublicDEBScripts()
			public.Version = "v4.10.4"
			public.Artifact.PackageName = "" // Public v4 manifests omit the package name.
			public.Artifact.Filename = "syswarden_4.10.4_amd64.deb"
			public.Artifact.SHA256 = nativeRepairPublicDEBSHA256
			// The later repair may be inactive even when the original update was active.
			prepared := nativeRepairDebtPublicPreparation{
				Schema: "syswarden-native-update-preparation/v2", Mode: "active", PackageName: "syswarden",
				Format: "deb", SourceContract: "historical-4.10.4-deb-noop-upgrade-v1", Source: public, Candidate: *candidate,
				Original: json.RawMessage(`{"preserved":true}`), RuntimeActivationPending: true,
			}
			if strings.HasSuffix(state, "-cooperative") {
				repair.Schema = "syswarden-native-repair-source/v1"
				prepared.Schema, prepared.SourceContract = "syswarden-native-update-preparation/v1", "source-and-candidate-bound-native-preservation-deb-post-invoke-v1"
				prepared.Source.Version, prepared.Source.Artifact.PackageName, prepared.Source.Artifact.Filename = "v5.00.0", "syswarden", "syswarden_5.00.0_amd64.deb"
				if state == "relabeled-legacy-cooperative" {
					prepared.Source.Archive.Scripts = fixture.plan.Source.Origin.Artifact.Archive.Scripts
					prepared.Source.Artifact.SHA256 = nativeDebtDigest([]byte("unverified legacy source"))
				} else if state == "relabeled-three-script-cooperative" {
					prepared.SourceContract = "source-and-candidate-bound-native-preservation-v1"
					prepared.Source.Artifact.SHA256 = nativeDebtDigest([]byte("unverified three-script source"))
				}
			}
			different := strings.Repeat("e", 64)
			switch state {
			case "update-v1":
				prepared.Schema = "syswarden-native-update-preparation/v1"
			case "unknown-update-schema":
				prepared.Schema = "syswarden-native-update-preparation/v3"
			case "missing-source-script":
				prepared.Source.Archive.Scripts = prepared.Source.Archive.Scripts[:3]
			case "changed-source-script":
				prepared.Source.Archive.Scripts[0].Size++
			case "other-public-bytes":
				prepared.Source.Artifact.SHA256 = different
			case "other-source-contract":
				prepared.SourceContract = "source-and-candidate-bound-native-preservation-v1"
			case "different-post-invoke-candidate":
				prepared.Candidate.Archive.Scripts = prepared.Candidate.Archive.Scripts[:2]
			case "other-candidate-metadata":
				prepared.Candidate.Archive.MetadataSHA256 = different
			case "other-candidate-signature":
				prepared.Candidate.SignatureSHA256 = different
			}
			prepRaw := apkDebtTestJSON(t, prepared)
			prepDigest := nativeDebtDigest(prepRaw)
			prepDir := filepath.Join(updates, "preparation-"+prepDigest)
			if err := os.Mkdir(prepDir, 0700); err != nil {
				t.Fatal(err)
			}
			apkDebtTestWrite(t, prepDir, "plan.json", prepRaw)
			execution := nativeDebtExecution{
				SourceExecutableFence: nativeDebtHistoricalFence, Schema: "syswarden-native-update-execution/v1",
				PreparationSHA256: prepDigest, Mode: prepared.Mode, PackageName: prepared.PackageName, Format: prepared.Format,
				SourceContract: prepared.SourceContract, Original: prepared.Original, SourceArtifactSHA256: prepared.Source.Artifact.SHA256,
				CandidateArtifactSHA256: prepared.Candidate.Artifact.SHA256, CandidateCLISHA256: repair.Tool.Executable.SHA256,
				RuntimeActivationPending: true,
			}
			if strings.HasSuffix(state, "-cooperative") {
				execution.SourceExecutableFence = ""
			}
			switch state {
			case "other-preparation":
				execution.PreparationSHA256 = different
			case "other-candidate-archive":
				execution.CandidateArtifactSHA256 = different
			case "other-executable":
				execution.CandidateCLISHA256 = different
			case "other-original":
				execution.Original = json.RawMessage(`{"preserved":false}`)
			}
			_, execDir := nativeDebtExecutionFixture(t, updates, execution, true, true)
			repair.Origin.UpdateExecutionSHA256 = strings.TrimPrefix(filepath.Base(execDir), "execution-")
			repair.Origin.UpdatePreparationSHA256 = prepDigest
			closed := filepath.Join(execDir, "terminal-closed.json")
			if state == "rehashed-origin-hooks" {
				nativeDebtMutateHandoff(t, execDir, "substitute-phase")
			}
			closureFile := closed
			if state == "resources-as-closure" {
				closureFile = filepath.Join(execDir, "resources-closed.json")
			}
			raw, err := os.ReadFile(closureFile) // #nosec G304 -- Fixed record names in a test-owned temporary directory.
			if err != nil {
				t.Fatal(err)
			}
			repair.Origin.TerminalClosureSHA256 = nativeDebtDigest(raw)
			switch state {
			case "old-repair-without-origin", "old-repair-with-public-origin":
				repair.Schema = "syswarden-native-repair-source/v1"
				if state == "old-repair-without-origin" {
					if err := os.Rename(updates, updates+"-retained"); err != nil {
						t.Fatal(err)
					}
				}
			case "unknown-repair-schema":
				repair.Schema = "syswarden-native-repair-source/v3"
			case "base-repair":
				repair.PackageName = "syswarden-base"
				candidate.Artifact.PackageName = repair.PackageName
				candidate.Artifact.Filename = "syswarden-base_5.00.1_amd64.deb"
			case "other-execution":
				repair.Origin.UpdateExecutionSHA256 = different
			case "missing-post-invoke-origin":
				repair.Origin.TerminalClosureSHA256 = different
			case "wrong-closure":
				repair.Origin.TerminalClosureSHA256 = different
			case "missing-preparation", "missing-execution", "missing-closure":
				name := map[string]string{"missing-preparation": filepath.Join(prepDir, "plan.json"), "missing-execution": filepath.Join(execDir, "execution-plan.json"), "missing-closure": closed}[state]
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			case "damaged-fence":
				apkDebtTestWrite(t, execDir, "source-fenced.json", []byte("{}\n"))
			case "origin-dispatcher":
				apkDebtTestWrite(t, updates, "active-hook", []byte("active dispatcher\n"))
			case "origin-transport":
				apkDebtTestWrite(t, execDir, "native-handoff.sock", []byte("unexpected custody\n"))
			}
			registration := fixture.plan.Registration
			registration.Name = repair.PackageName
			review := nativeRepairDebtPreparation{
				Schema: "syswarden-native-repair-preparation/v1", Operation: nativeRepairDebtOperation, Source: repair, Registration: registration,
				NativeManager: fixture.plan.NativeManager, PreparedAtUnix: 1700000000, ExpiresAtUnix: 1700003600, ActivationAuthorityUnchanged: true,
			}
			write := func(prefix, name string, value any) string {
				t.Helper()
				raw := apkDebtTestJSON(t, value)
				digest := nativeDebtDigest(raw)
				dir := filepath.Join(repairs, prefix+digest)
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				apkDebtTestWrite(t, dir, name, raw)
				return digest
			}
			uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
			digest := write("preparation-", "plan.json", review)
			allowed := state == "closed-public" || state == "closed-post-invoke-public" || state == "old-repair-without-origin" || state == "old-repair-with-public-origin"
			if err := verifyNativeRepairDebtAt(t.Context(), repairs, uid, gid); (err == nil) != allowed {
				t.Fatal("incorrect repair preparation admission", err)
			}
			unarmed := fixture.plan
			unarmed.PreparationSHA256, unarmed.Source, unarmed.Registration = digest, repair, registration
			execDigest := write("execution-", "execution-plan.json", unarmed)
			if err := inspectNativeRepairExecutionDebt(t.Context(), repairs, "execution-"+execDigest, uid, gid, true, ""); (err == nil) != allowed {
				t.Fatal("incorrect paired repair recovery admission", err)
			}
			if state == "closed-public" || state == "closed-post-invoke-public" {
				gatePath := filepath.Join(updates, "active-hook")
				if err := os.WriteFile(gatePath, nativeRepairDebtGate(execDigest), 0700); err != nil { // #nosec G306 -- Verify the protected test dispatcher mode.
					t.Fatal(err)
				}
				if err := verifyNativeRepairDebtExceptExecutionAt(t.Context(), repairs, uid, gid, execDigest, execDigest); err != nil {
					t.Fatal("read-only partial observation rejected its exact repair gate", err)
				}
				for _, rejected := range []string{"", different} {
					if err := verifyNativeRepairDebtExceptExecutionAt(t.Context(), repairs, uid, gid, execDigest, rejected); err == nil {
						t.Fatal("ordinary or foreign dispatcher exception was accepted")
					}
				}
				if err := os.WriteFile(gatePath, nativeRepairDebtGate(different), 0700); err != nil { // #nosec G306 -- Verify the protected test dispatcher mode.
					t.Fatal(err)
				}
				if err := verifyNativeRepairDebtExceptExecutionAt(t.Context(), repairs, uid, gid, execDigest, execDigest); err == nil {
					t.Fatal("foreign repair dispatcher was accepted by the partial reader")
				}
			}
		})
	}
}
