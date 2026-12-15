//go:build linux

package sshpolicy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Synthetic source-consumption fields exercise the archive consumer only.
// They cannot qualify the installed build or call the public completion writer.
func acceptedRuntimeRetirementFixture(t *testing.T) (*restoredAccessFixtureState, sshRestorationAccepted) {
	t.Helper()
	x := observedRestoredAccessFixtureWithConsumption(t, true)
	issued, err := x.issue(t.Context(), digestBytes(x.request))
	if err != nil {
		t.Fatal(err)
	}
	x.reopen(t)
	proof := x.receipt(t, issued)
	recorded, err := x.record(t.Context(), issued.IssuanceSHA256, proof)
	if err != nil || !recorded.RecordDurable {
		t.Fatal(recorded, err)
	}
	x.reopen(t)
	issuanceImage, err := readSSHPrivateChild(x.journal.directory, sshRestoredAccessIssuanceName, x.journal.uid, maxSSHJournalBytes)
	if err != nil {
		t.Fatal(err)
	}
	evidenceImage, err := readSSHPrivateChild(x.journal.directory, sshRestoredAccessEvidenceName, x.journal.uid, maxSSHJournalBytes)
	if err != nil {
		t.Fatal(err)
	}
	observationImage, err := readSSHPrivateChild(x.journal.directory, sshRuntimeRecoveryObservationName, x.journal.uid, maxSSHJournalBytes)
	if err != nil {
		t.Fatal(err)
	}
	var observation sshRuntimeRecoveryObservation
	if err := json.Unmarshal(observationImage.data, &observation); err != nil {
		t.Fatal(err)
	}
	records, err := observeSSHRuntimeRecoveryRecordsWithAccess(x.journal, &issuanceImage, &evidenceImage)
	if err != nil {
		t.Fatal(err)
	}
	records[sshRestoredAccessIssuanceName] = sshImageDigest(issuanceImage)
	records[sshRestoredAccessEvidenceName] = sshImageDigest(evidenceImage)
	history, err := sshActivationDigest(records)
	if err != nil {
		t.Fatal(err)
	}
	terminal := sshRestorationAccepted{Schema: 1, Purpose: sshRestorationAcceptedPurpose, Transaction: issued.Transaction, Plan: x.plan.summary.PlanSHA256, Recovery: x.recovery, Parser: x.deps.parserDigest, Restored: observation.Restored,
		Build: observation.Build, Inputs: observation.Inputs, Environment: observation.Environment, Configuration: observation.Configuration, Observation: digestBytes(observationImage.data), ObservationImage: sshImageDigest(observationImage), Request: digestBytes(issued.Request), Issuance: issued.IssuanceSHA256, IssuanceImage: sshImageDigest(issuanceImage), Evidence: recorded.RecordSHA256, EvidenceImage: sshImageDigest(evidenceImage), Controller: digestBytes(x.authority.controller), History: history, AcceptedAt: x.now.Unix(), ControllerPublic: x.key.Public().(ed25519.PublicKey)}
	return x, terminal
}

func TestSSHRuntimeAcceptedRetirementRequiresCompleteBoundHistory(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"valid", "wrong-signing-key", "changed-history", "changed-consumption", "wrong-purpose", "missing-acceptance", "extra-file-only-phase", "expired-acceptance"} {
		t.Run(scenario, func(t *testing.T) {
			x, terminal := acceptedRuntimeRetirementFixture(t)
			switch scenario {
			case "wrong-signing-key":
				terminal.ControllerPublic = make([]byte, ed25519.PublicKeySize)
			case "changed-history":
				terminal.History = strings.Repeat("f", 64)
			case "changed-consumption":
				terminal.Environment = strings.Repeat("f", 64)
			case "wrong-purpose":
				terminal.Purpose = sshActivationAcceptedPurpose
			case "expired-acceptance":
				terminal.AcceptedAt += 600
			}
			if scenario != "missing-acceptance" {
				wire, err := json.Marshal(terminal)
				if err != nil {
					t.Fatal(err)
				}
				if err := x.journal.writeRecord(sshRestorationAcceptedName, wire); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "extra-file-only-phase" {
				if err := x.journal.writeRecord(sshRollbackStartName, []byte("{}")); err != nil {
					t.Fatal(err)
				}
			}
			if err := x.journal.Close(); err != nil {
				t.Fatal(err)
			}
			owner := fixtureOwner(t, x.f)
			err := retireSSHRestoredTransaction(t.Context(), x.f.root, os.Geteuid(), owner.Instance, x.plan.summary.PlanSHA256, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults())
			parent, parentErr := openSSHStateParent(x.f.root, os.Geteuid())
			if parentErr != nil {
				t.Fatal(parentErr)
			}
			defer parent.Close()
			if scenario == "valid" {
				if err != nil {
					t.Fatal("accepted runtime history did not retire", err)
				}
				if err := checkSSHRestoredRetirements(x.f.root, parent, os.Geteuid()); err != nil {
					t.Fatal("retained runtime history failed custody", err)
				}
				if err := sshChildAbsent(parent, sshStateName); err != nil {
					t.Fatal("active journal remains", err)
				}
			} else {
				if err == nil {
					t.Fatal("incomplete or invalid runtime history retired")
				}
				if _, err := verifySSHStateOwner(x.f.root, os.Geteuid()); err != nil {
					t.Fatal("refusal lost active ownership", err)
				}
				if _, err := readSSHPrivateChild(parent, sshRestoredPrefix+owner.Instance+".intent.json", os.Geteuid(), maxSSHOwnerBytes); !errors.Is(err, unix.ENOENT) {
					t.Fatal("invalid history published retirement intent", err)
				}
			}
		})
	}
}

func TestSSHLegacyResumeRequiresItsAcceptedRuntimeHistoryForArchiving(t *testing.T) {
	if restoredSSHRecordVersion(1, sshLegacyResumeName) || validSSHRestoredFileCount(1, 10, 1) {
		t.Fatal("file-only retirement recognized a runtime resume binding")
	}
	x, terminal := acceptedRuntimeRetirementFixture(t)
	wire, err := json.Marshal(terminal)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.journal.writeRecord(sshRestorationAcceptedName, wire); err != nil {
		t.Fatal(err)
	}
	// A genuine accepted V4 transaction cannot acquire additional archival
	// authority when a root-owned regular file uses the binding's fixed name.
	x.f.write(sshJournalDirectory+"/"+sshLegacyResumeName, "{}")
	if err := x.journal.Close(); err != nil {
		t.Fatal(err)
	}
	owner := fixtureOwner(t, x.f)
	err = retireSSHRestoredTransaction(t.Context(), x.f.root, os.Geteuid(), owner.Instance, x.plan.summary.PlanSHA256, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults())
	if err == nil {
		t.Fatal("retirement adopted an unrelated name")
	}
	data, err := os.ReadFile(x.f.path(sshJournalDirectory + "/" + sshLegacyResumeName))
	if err != nil || string(data) != "{}" {
		t.Fatal("refusal changed the administrator file", err)
	}
	if _, err := os.Lstat(x.f.path(sshStateParent + "/" + sshRestoredPrefix + owner.Instance + ".intent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal issued private archival authority", err)
	}
}
