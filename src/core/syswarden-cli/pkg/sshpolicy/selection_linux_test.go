//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"syswarden-cli/pkg/sshselection"
)

func TestSSHTransactionRequiresMatchingTOMLSelection(t *testing.T) {
	for _, content := range []string{"", "[ssh]\n", "[ssh]\nhardening = \"disabled\"\n", "[ssh]\nhardening = \"cis\"\n"} {
		t.Run(content, func(t *testing.T) {
			f, _, deps := transactionFixture(t)
			f.write(sshselection.Path, content)
			plan := f.plan()
			deps.run = func(context.Context, *parserImage, string, string) ([]byte, error) {
				t.Fatal("unselected SSH hardening invoked the parser")
				return nil, nil
			}
			result, err := executeSSHTransaction(context.Background(), f.root, os.Geteuid(), plan.summary.PlanSHA256, deps)
			if err == nil || result.Published || result.Transaction != "" || result.RecoveryRequired {
				t.Fatal("accepted undeclared, disabled or mismatched hardening", result, err)
			}
			if _, err := os.Lstat(f.path(sshJournalDirectory)); !os.IsNotExist(err) {
				t.Fatal("unselected hardening created a journal")
			}
			if _, err := os.Lstat(f.path(DropInPath)); !os.IsNotExist(err) {
				t.Fatal("unselected hardening created an active policy")
			}
		})
	}
}

func TestSSHAbsentSelectionDoesNotInferConsentFromLegacyCore(t *testing.T) {
	f := planFixture(t, includeDropIns)
	f.write("/etc/syswarden/config/modules/00-core.toml", "[core]\nhardening_enabled = true\ncis_l2_hardening = true\n")
	plan := f.plan()
	if plan.summary.SSHHardening != "disabled" || plan.summary.SSHSelectionDeclared {
		t.Fatal("legacy OS/CIS settings granted SSH consent", plan.summary)
	}
	if err := plan.selection.Authorize(plan.intent.Owner, plan.intent.Profile); err == nil {
		t.Fatal("missing module authorized publication")
	}
	f.write(sshselection.Path, "[ssh]\nhardening = \"forwarding\"\n")
	if next := f.plan(); next.summary.PlanSHA256 == plan.summary.PlanSHA256 || !next.summary.SSHSelectionDeclared {
		t.Fatal("new explicit selection did not invalidate approval")
	}
}

func TestSSHSelectionRecheckedBeforeAndDuringTransaction(t *testing.T) {
	for _, phase := range []string{"before", "parser", "label"} {
		t.Run(phase, func(t *testing.T) {
			f, plan, deps := transactionFixture(t)
			mutate := func() { f.write(sshselection.Path, "[ssh]\nhardening = \"disabled\"\n") }
			switch phase {
			case "before":
				mutate()
			case "parser":
				run := deps.run
				deps.run = func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
					mutate()
					return run(ctx, image, mode, access)
				}
			case "label":
				resolve := deps.resolveLabel
				deps.resolveLabel = func(ctx context.Context, snapshot inventorySnapshot) (*sshTargetLabel, error) {
					mutate()
					return resolve(ctx, snapshot)
				}
			}
			result, err := executeSSHTransaction(context.Background(), f.root, os.Geteuid(), plan.summary.PlanSHA256, deps)
			if err == nil || result.Published || result.Transaction != "" {
				t.Fatal("changed consent was accepted", result, err)
			}
			if _, err := os.Lstat(f.path(sshJournalDirectory)); !os.IsNotExist(err) {
				t.Fatal("changed consent created a journal")
			}
		})
	}
}

func TestSSHSelectionStorageAndDigestAreAttested(t *testing.T) {
	for _, scenario := range []string{"mode", "symlink", "hardlink", "writable parent", "oversize", "invalid", "replace", "comment", "remove"} {
		t.Run(scenario, func(t *testing.T) {
			f, plan, _ := transactionFixture(t)
			switch scenario {
			case "mode":
				if err := f.chmod(sshselection.Path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(f.path(sshselection.Path)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(f.path(IntentPath), f.path(sshselection.Path)); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(f.path(sshselection.Path), f.path("/etc/syswarden/config/modules/alias")); err != nil {
					t.Fatal(err)
				}
			case "writable parent":
				if err := f.chmod("/etc/syswarden/config/modules", 0777); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				f.write(sshselection.Path, strings.Repeat("#", sshselection.MaxBytes+1))
			case "invalid":
				f.write(sshselection.Path, "[ssh]\nhardening = true\n")
			case "replace", "remove":
				if err := os.Remove(f.path(sshselection.Path)); err != nil {
					t.Fatal(err)
				}
				if scenario == "replace" {
					f.write(sshselection.Path, "[ssh]\nhardening = \"forwarding\"\n")
				}
			case "comment":
				f.write(sshselection.Path, "[ssh]\nhardening = \"forwarding\"\n# reviewed again\n")
			}
			next, err := inspectPlan(f.root, os.Geteuid())
			switch scenario {
			case "replace", "comment", "remove":
				if err != nil || next.summary.PlanSHA256 == plan.summary.PlanSHA256 {
					t.Fatal("changed selection did not invalidate plan", err)
				}
			default:
				if err == nil {
					t.Fatal("accepted unsafe selection storage")
				}
			}
		})
	}
}

func TestSSHSelectionChangeDuringPublicationRetainsRecoveryEvidence(t *testing.T) {
	f, plan, deps := transactionFixture(t)
	link := deps.publication.link
	deps.publication.link = func(oldFD int, oldPath string, newFD int, newPath string, flags int) error {
		err := link(oldFD, oldPath, newFD, newPath, flags)
		if err == nil {
			f.write(sshselection.Path, "[ssh]\nhardening = \"disabled\"\n")
		}
		return err
	}
	result, err := executeSSHTransaction(context.Background(), f.root, os.Geteuid(), plan.summary.PlanSHA256, deps)
	if err == nil || result.Published || !result.RecoveryRequired || result.Transaction == "" {
		t.Fatal("changed consent during publication lost recovery status", result, err)
	}
	if _, err := os.Lstat(f.path(DropInPath)); !os.IsNotExist(err) {
		t.Fatal("published active policy despite changed consent")
	}
	journal := fixtureJournal(t, f)
	record, err := journal.read()
	if err != nil || record.PlanSHA256 != plan.summary.PlanSHA256 {
		t.Fatal("lost original approval evidence", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSSHObservationAndPortInspectionDoNotRequireSelection(t *testing.T) {
	f := planFixture(t, includeDropIns)
	declaration, err := parseIntent([]byte(validIntentJSON))
	if err != nil {
		t.Fatal(err)
	}
	declaration.Owner, declaration.Profile = "external", "observe"
	f.intent(declaration)
	plan := f.plan()
	if err := plan.selection.Authorize("external", "observe"); err != nil {
		t.Fatal("observation required hardening opt-in", err)
	}
	f.write(sshselection.Path, "[ssh]\nhardening = true\n")
	inventory, err := openInventory(f.root, os.Geteuid())
	if err != nil {
		t.Fatal("plain SSH inventory should not depend on migration selection", err)
	}
	if err := inventory.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSSHSelectionGenerationSurvivesReusedStatMetadata(t *testing.T) {
	f, plan, deps := transactionFixture(t)
	original := plan.inventory.selectionGeneration
	if !lowerDigest.MatchString(original) {
		t.Fatal("missing filesystem object generation")
	}
	if err := os.Remove(f.path(sshselection.Path)); err != nil {
		t.Fatal(err)
	}
	f.write(sshselection.Path, string(plan.inventory.files[sshselection.Path]))
	current, err := inspectPlan(f.root, os.Geteuid())
	if err != nil || current.inventory.selectionGeneration == original {
		t.Fatal("replacement reused the original filesystem handle", err)
	}
	sameStat := plan
	sameStat.inventory.selectionGeneration = current.inventory.selectionGeneration
	if planDigest(sameStat) == planDigest(plan) {
		t.Fatal("indistinguishable stat metadata concealed a new selection object")
	}
	result, err := executeSSHTransaction(t.Context(), f.root, os.Geteuid(), plan.summary.PlanSHA256, deps)
	if err == nil || result.Published || result.Transaction != "" {
		t.Fatal("old consent opened a new transaction", err)
	}
}

func TestSSHSelectionGenerationReadsLegacySealedPublication(t *testing.T) {
	f, plan, deps, journal := ownedPublicationFixture(t)
	prepared, err := journal.read()
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Schema != 2 || prepared.SelectionGeneration != plan.inventory.selectionGeneration {
		t.Fatal("fresh preparation did not seal consent")
	}
	original, err := json.Marshal(prepared)
	if err != nil {
		t.Fatal(err)
	}
	old := prepared
	old.Schema = 1
	old.SelectionGeneration = ""
	plan.inventory.selectionGeneration = ""
	old.PlanSHA256 = planDigest(plan)
	raw, err := json.Marshal(old)
	if err != nil || bytes.Contains(raw, []byte("selection_generation_sha256")) {
		t.Fatal("legacy preparation encoding changed", err)
	}
	for step := 1; step <= 3; step++ {
		for _, done := range []bool{false, true} {
			phase, err := journal.readPublication(step, done, prepared, digestBytes(original))
			if err != nil {
				t.Fatal(err)
			}
			phase.Before.SelectionGeneration = ""
			if phase.After != nil {
				phase.After.SelectionGeneration = ""
			}
			phase.Prepared = digestBytes(raw)
			data, err := json.Marshal(phase)
			if err != nil || bytes.Contains(data, []byte("selection_generation_sha256")) {
				t.Fatal("legacy phase encoding changed", err)
			}
			f.write(sshJournalDirectory+"/"+sshPublicationName(step, done), string(data))
		}
	}
	f.write(sshJournalDirectory+"/"+sshPreparedRecord, string(raw))
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal = fixtureJournal(t, f)
	record, err := journal.read()
	if err != nil || record.PlanSHA256 != old.PlanSHA256 {
		t.Fatal("lost canonical legacy journal", err)
	}
	historical, err := recoverSSHPlan(journal, record, digestBytes(raw))
	if err != nil || historical.summary.PlanSHA256 != old.PlanSHA256 || historical.inventory.selectionGeneration != "" {
		t.Fatal("invented or lost historical consent", err)
	}
	pos, err := inspectSSHPublication(journal)
	if err != nil || pos != (sshPublicationPosition{3, "complete"}) {
		t.Fatal("legacy publication is unreadable", err)
	}
	if err := rollbackSSHConfiguration(t.Context(), journal, old.PlanSHA256, publicationFixtureParser(f), func() error { return nil }, sshPublicationDefaults()); err == nil {
		t.Fatal("legacy approval authorized a new rollback")
	}
	if _, err := journal.readRecord(sshRollbackStartName); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy inspection created rollback authority", err)
	}
	result, err := verifySSHOwnedPublication(t.Context(), journal, old.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser)
	if err != nil || !result.OwnershipVerified || !result.PublicationObserved {
		t.Fatal("owned verification could not read sealed legacy publication", err)
	}
	if _, err := attemptSSHActivation(t.Context(), journal, old.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser, func(context.Context, func() error) (sshActivationLease, error) {
		t.Fatal("legacy consent opened a reload lease")
		return nil, ErrInventoryUnsafe
	}); err == nil {
		t.Fatal("legacy consent authorized a reload")
	}
	owned, err := inspectSSHOwnedPublication(journal, old.PlanSHA256, deps.parserDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	owned.inventory.SelectionGeneration = ""
	intent, err := makeSSHActivationIntent(owned, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	f.write(sshJournalDirectory+"/"+sshActivationIntentName, string(wire))
	assessment, err := assessSSHActivation(t.Context(), journal, old.PlanSHA256, deps.parserDigest, ownedEndpointParser(deps.run), deps.checkParser, ownedEndpointListener(deps.parserDigest))
	if err != nil || !assessment.IntentObserved || !assessment.RecoveryRequired || !assessment.Publication.OwnershipVerified {
		t.Fatal("activation assessment could not read sealed legacy intent", err)
	}

	intentImage, err := readSSHPrivateChild(journal.directory, sshActivationIntentName, journal.uid, 2048)
	if err != nil {
		t.Fatal(err)
	}
	process, err := sshActivationDigest(assessment.Endpoints.Listeners.Process)
	if err != nil {
		t.Fatal(err)
	}
	observation := sshActivationObservation{Schema: 1, Purpose: sshActivationObservationPurpose, Transaction: old.Transaction, Plan: old.PlanSHA256, Parser: deps.parserDigest, Intent: digestBytes(wire), IntentImage: sshImageDigest(intentImage), Publication: intent.Publication, Target: intent.Target, Method: sshRuntimeRecoveryObservationMethod, ProcessSummarySHA256: process, BeforeSocketsSHA256: strings.Repeat("c", 64), AfterSocketsSHA256: assessment.Endpoints.Listeners.SocketsSHA256}
	observationWire, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	f.write(sshJournalDirectory+"/"+sshActivationObservationName, string(observationWire))
	withObservation, err := assessSSHActivation(t.Context(), journal, old.PlanSHA256, deps.parserDigest, ownedEndpointParser(deps.run), deps.checkParser, ownedEndpointListener(deps.parserDigest))
	if err != nil || !withObservation.ReloadObservationObserved || withObservation.ReloadObservationSHA256 != digestBytes(observationWire) {
		t.Fatal("lost sealed legacy reload observation", err)
	}
	calls, closes := 0, 0
	bind := runtimeRecoveryBinder(t, journal, &calls, &closes)
	review, err := recoverSSHActivatedConfiguration(t.Context(), journal, old.PlanSHA256, deps.parserDigest, "", deps.run, deps.checkParser, bind, sshPublicationDefaults())
	if err != nil || !lowerDigest.MatchString(review.RecoverySHA256) || review.RecoverySHA256 == old.PlanSHA256 {
		t.Fatal("legacy recovery did not require a separate current review", err)
	}
	if _, err := recoverSSHActivatedConfiguration(t.Context(), journal, old.PlanSHA256, deps.parserDigest, old.PlanSHA256, deps.run, deps.checkParser, bind, sshPublicationDefaults()); err == nil {
		t.Fatal("historical plan authorized inverse")
	}
	if _, err := journal.readRecord(sshRuntimeRecoveryName); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("inspection or refused approval changed history", err)
	}
	ops := sshPublicationDefaults()
	ops.rename = func(a int, b string, c int, d string, flags uint) error {
		if err := unix.Renameat2(a, b, c, d, flags); err != nil {
			return err
		}
		return unix.EIO
	}
	partial, err := recoverSSHActivatedConfiguration(t.Context(), journal, old.PlanSHA256, deps.parserDigest, review.RecoverySHA256, deps.run, deps.checkParser, bind, ops)
	if !errors.Is(err, unix.EIO) || !partial.IntentDurable || calls != 0 {
		t.Fatal("failed to interrupt the generation-bound inverse", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal = fixtureJournal(t, f)
	before, err := observeSSHRuntimeRecoveryRecords(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.path(sshselection.Path)); err != nil {
		t.Fatal(err)
	}
	f.write(sshselection.Path, string(plan.inventory.files[sshselection.Path]))
	for _, approval := range []string{"", review.RecoverySHA256} {
		result, err := recoverSSHActivatedConfiguration(t.Context(), journal, old.PlanSHA256, deps.parserDigest, approval, deps.run, deps.checkParser, runtimeRecoveryBinder(t, journal, &calls, &closes), sshPublicationDefaults())
		if err == nil || result.RecoverySHA256 != "" || calls != 0 {
			t.Fatal("replacement selection authorized resuming the inverse", err)
		}
	}
	after, err := observeSSHRuntimeRecoveryRecords(journal)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("refusal changed recovery history", err)
	}

}

func TestSSHSelectionGenerationRejectsStrippedJournalField(t *testing.T) {
	f, _, prepared, journal := completedPublicationFixture(t)
	obj, err := json.Marshal(prepared)
	if err != nil {
		t.Fatal(err)
	}
	phase, err := journal.readPublication(1, false, prepared, digestBytes(obj))
	if err != nil {
		t.Fatal(err)
	}
	phase.Before.SelectionGeneration = ""
	serialized, err := json.Marshal(phase)
	if err != nil {
		t.Fatal(err)
	}
	f.write(sshJournalDirectory+"/"+sshPublicationName(1, false), string(serialized))
	if _, err := journal.readPublication(1, false, prepared, digestBytes(obj)); err == nil {
		t.Fatal("new journal downgraded after loss of generation")
	}
	prepared.SelectionGeneration = ""
	if err := prepared.validate(journal.uid); err == nil {
		t.Fatal("new preparation accepted missing generation")
	}
}

func TestSSHSelectionGenerationRefusesUnsupportedFilesystem(t *testing.T) {
	f, err := os.Open("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if generation, err := sshSelectionFileGeneration(int(f.Fd())); generation != "" || !errors.Is(err, ErrInventoryUnsafe) {
		t.Fatal("unreviewed filesystem supplied SSH consent", err)
	}
}

func TestSSHSelectionGenerationRequiresFreshRetirementApproval(t *testing.T) {
	before := sshStoredInventory{}
	approved := strings.Repeat("a", 64)
	current := sshStoredInventory{SelectionGeneration: approved}
	if !matchesSSHRetirementInventory(current, before, approved) || matchesSSHRetirementInventory(current, before, "") || matchesSSHRetirementInventory(current, before, strings.Repeat("b", 64)) || matchesSSHRetirementInventory(current, current, approved) {
		t.Fatal("private retirement consumed a different generation scope")
	}
}
