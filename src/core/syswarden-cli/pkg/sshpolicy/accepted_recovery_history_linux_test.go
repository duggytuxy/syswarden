//go:build linux

package sshpolicy

import (
	"context"
	"os"
	"testing"
)

// Opaque historical access/terminal bytes grant no proof. Recovery separately
// verifies ownership, both parsed graphs and its independently approved target.
func TestSSHAcceptedForwardHistoryCanRestoreWithoutReusingAcceptance(t *testing.T) {
	for _, scenario := range []string{"valid", "terminal-replaced-after-review", "unexpected-record"} {
		t.Run(scenario, func(t *testing.T) {
			f, plan, deps, journal := ownedPublicationFixture(t)
			observed := restoringReloadObservationFixture(t)
			calls := 0
			bind := observedRecoveryBinder(t, observed, &calls)
			result, err := attemptSSHActivation(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser, func(ctx context.Context, guard func() error) (sshActivationLease, error) {
				return bind(ctx, guard, nil)
			})
			if err != nil || !result.ObservationDurable {
				t.Fatal(result, err)
			}
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			journal = fixtureJournal(t, f)
			for _, name := range []string{sshAccessIssuanceName, sshAccessEvidenceName, sshActivationAcceptedName} {
				if err := journal.writeRecord(name, []byte(`{"opaque historical bytes":"never new authority"}`)); err != nil {
					t.Fatal(err)
				}
			}
			evidence, err := readSSHPrivateChild(journal.directory, sshAccessEvidenceName, journal.uid, maxSSHJournalBytes)
			if err != nil {
				t.Fatal(err)
			}
			issuance, err := readSSHPrivateChild(journal.directory, sshAccessIssuanceName, journal.uid, maxSSHJournalBytes)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := inspectSSHActivationAccessHistory(journal, plan.summary.PlanSHA256, deps.parserDigest, &evidence, &issuance); err == nil {
				t.Fatal("ordinary access reader adopted occupied terminal slot")
			}
			before, err := observeSSHRuntimeRecoveryRecords(journal)
			if err != nil {
				t.Fatal(err)
			}
			reloads, closes := 0, 0
			recoverBind := runtimeRecoveryBinder(t, journal, &reloads, &closes)
			approved := runtimeRecoveryPlan(t, journal, plan, deps, recoverBind)
			switch scenario {
			case "terminal-replaced-after-review":
				name := sshJournalDirectory + "/" + sshActivationAcceptedName
				if err := os.Rename(f.path(name), f.path(name+".saved")); err != nil {
					t.Fatal(err)
				}
				f.write(name, `{"different":"still not authority"}`)
				if err := os.Remove(f.path(name + ".saved")); err != nil {
					t.Fatal(err)
				}
			case "unexpected-record":
				f.write(sshJournalDirectory+"/unreviewed.json", "{}")
			}
			restored, err := recoverSSHActivatedConfiguration(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, approved, deps.run, deps.checkParser, recoverBind, sshPublicationDefaults())
			if scenario != "valid" {
				if err == nil || restored.IntentDurable || restored.RequestReturned || reloads != 0 {
					t.Fatal("changed history used old recovery approval", restored, err)
				}
				return
			}
			if err != nil || !restored.ConfigurationRestored || !restored.RequestReturned || !restored.RecoveryRequired || reloads != 1 {
				t.Fatal(restored, err)
			}
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			journal = fixtureJournal(t, f)
			after, err := observeSSHRuntimeRecoveryRecords(journal)
			if err != nil {
				t.Fatal(err)
			}
			for name, digest := range before {
				if after[name] != digest {
					t.Fatal("original accepted history changed", name)
				}
			}
		})
	}
}
