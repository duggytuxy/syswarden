//go:build linux

package system

import (
	"context"
	"strings"
	"testing"
)

func TestNativeRepairHistoricalSystemdRelations(t *testing.T) {
	const publicDEBSHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
	const historical = "historical-4.10.4-deb-noop-upgrade-v1"
	for _, test := range []struct {
		name, updateSchema, contract, originalSHA256, repairSchema string
		wantHistorical, wantAccepted                               bool
	}{
		{"fresh-historical", nativeUpdatePreparationV2, historical, publicDEBSHA256, nativeRepairSourceV2, true, true},
		{"old-repair-from-historical-v2", nativeUpdatePreparationV2, historical, publicDEBSHA256, nativeRepairSourceV1, true, true},
		{"old-historical", nativeUpdatePreparationV1, historical, publicDEBSHA256, nativeRepairSourceV1, false, true},
		{"cooperative", nativeUpdatePreparationV1, nativeUpdateProtocol, strings.Repeat("a", 64), nativeRepairSourceV1, false, true},
		{"v2-on-old-historical", nativeUpdatePreparationV1, historical, publicDEBSHA256, nativeRepairSourceV2, false, false},
		{"v2-on-cooperative", nativeUpdatePreparationV1, nativeUpdateProtocol, strings.Repeat("a", 64), nativeRepairSourceV2, false, false},
		{"v2-on-other-archive", nativeUpdatePreparationV2, historical, strings.Repeat("f", 64), nativeRepairSourceV2, false, false},
		{"other-repair-name", nativeUpdatePreparationV2, historical, publicDEBSHA256, nativeRepairSourceV2, true, false},
		{"unknown-repair-schema", nativeUpdatePreparationV2, historical, publicDEBSHA256, "syswarden-native-repair-source/v3", true, false},
		{"missing-repair-schema", nativeUpdatePreparationV2, historical, publicDEBSHA256, "", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := nativeRepairPreparationFixture()
			plan.Registration.Name = "syswarden"
			plan.Source.PackageName, plan.Source.Schema = plan.Registration.Name, test.repairSchema
			artifact := plan.Source.Origin.Artifact
			artifact.Artifact.PackageName, artifact.Archive.identity.name = plan.Registration.Name, plan.Registration.Name
			target, err := nativeUpdateTarget(artifact.Version, packageFormatDEB, plan.Registration.Name)
			if err != nil {
				t.Fatal(err)
			}
			artifact.Artifact.Filename = target.filename

			update := nativeUpdatePairFixture()
			update.Schema, update.PackageName, update.SourceContract = test.updateSchema, plan.Registration.Name, test.contract
			update.Source.Version, update.Source.Artifact.SHA256, update.Candidate = "v4.10.4", test.originalSHA256, artifact
			execution := nativeUpdateExecution{PreparationSHA256: plan.Source.Origin.UpdatePreparationSHA256}
			origin := nativeRepairOriginFromClosedUpdate(update, execution, plan.Source.Origin.UpdateExecutionSHA256, plan.Source.Origin.TerminalClosureSHA256)
			expectedSchema := nativeRepairSourceV1
			if test.wantHistorical {
				expectedSchema = nativeRepairSourceV2
			}
			if origin.freshSourceSchema != expectedSchema {
				t.Fatalf("fresh schema %q, want %q", origin.freshSourceSchema, expectedSchema)
			}
			plan.Source.Origin = origin
			if test.name == "other-repair-name" {
				plan.Source.PackageName, plan.Registration.Name = "syswarden-base", "syswarden-base"
			}
			checkObservation := func(s *nativeRepairSource) {
				t.Helper()
				inputs, err := nativeObservationInputsForRepair(s)
				if err != nil {
					t.Fatal(err)
				}
				if inputs.SourceContract != nativeUpdateProtocol || inputs.Source.Artifact != artifact.Artifact || inputs.Candidate.Artifact != artifact.Artifact || inputs.historical != nil {
					t.Fatal("repair did not retain its independent exact reinstall contract")
				}
				observe := func(relation, command string) string {
					t.Helper()
					properties := map[string]string{"LoadState": "loaded", "NeedDaemonReload": "no", "After": relation, "ExecStart": command}
					var raw strings.Builder
					for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
						raw.WriteString(key + "=" + properties[key] + "\n")
					}
					_, loaded, _, err := nativeObservedUnitProperties([]byte(raw.String()), inputs)
					if err != nil {
						t.Fatal(err)
					}
					return loaded
				}
				first := observe("z.target a.service", "first second")
				if (first == observe("a.service z.target", "first second")) != (s.Schema == nativeRepairSourceV2) ||
					first == observe("z.target b.service", "first second") || first == observe("z.target a.service", "second first") {
					t.Fatal("repair changed the reviewed dependency or command comparison")
				}
			}
			if _, err := nativeObservationInputsForRepair(&plan.Source); (err == nil) != test.wantAccepted {
				t.Fatal("incorrect live observation admission", err)
			}
			// Exercise both protected readers with a controlled closed origin.
			// Its private schema is absent from the records and must be rederived.
			authenticate := func(_ context.Context, requested nativeRepairOrigin) (nativeRepairOrigin, error) {
				if requested.freshSourceSchema != "" {
					t.Fatal("serialized repair selected its own provenance")
				}
				return origin, attestNativeRepairOriginRecord(requested, origin)
			}
			directory := nativeRepairTestDirectory(t)
			persist := func(name string, record any) string {
				t.Helper()
				raw, err := apkExecutionJSON(record)
				if err != nil {
					t.Fatal(err)
				}
				if err := writeAPKTransitionBytes(directory, name, raw); err != nil {
					t.Fatal(err)
				}
				return apkTransitionDigest(raw)
			}
			digest := persist("plan.json", plan)
			review, err := readNativeRepairPreparationWithOrigin(t.Context(), directory, digest, authenticate)
			if (err == nil) != test.wantAccepted {
				t.Fatal("incorrect protected preparation admission", err)
			}
			proposed := nativeRepairContractFixture()
			proposed.PreparationSHA256, proposed.Source, proposed.Registration = digest, plan.Source, plan.Registration
			if test.wantAccepted {
				checkObservation(&review.Source)
				proposed, err = nativeRepairExecutionFor(review, digest)
				if err != nil {
					t.Fatal(err)
				}
			}
			digest = persist("execution-plan.json", proposed)
			retained, err := readNativeRepairExecutionWithOrigin(t.Context(), directory, digest, authenticate)
			if (err == nil) != test.wantAccepted {
				t.Fatal("incorrect protected execution admission", err)
			}
			if test.wantAccepted {
				checkObservation(&retained.Source)
			}
		})
	}
}
