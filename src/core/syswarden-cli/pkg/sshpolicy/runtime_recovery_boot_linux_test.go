//go:build linux

package sshpolicy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSSHRecoveryBootHistoryRejectsUnwitnessedBindings(t *testing.T) {
	f, _, _, journal := runtimeRecoveryFixture(t, false, false)
	original := strings.Repeat("a", 64)
	selection := strings.Repeat("b", 64)
	material := []byte("synthetic original lease preimage")
	intent := sshRuntimeRecoveryIntent{Target: digestBytes(material), Records: map[string]string{sshPreparedRecord: strings.Repeat("c", 64)}}
	records := map[string]string{sshPreparedRecord: intent.Records[sshPreparedRecord], sshRuntimeRecoveryName: strings.Repeat("d", 64), sshRuntimeRecoveryPhase(1, false): strings.Repeat("e", 64)}
	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		f.write(sshJournalDirectory+"/"+name, string(raw))
		image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHBootRecordBytes)
		if err != nil {
			t.Fatal(err)
		}
		records[name] = sshImageDigest(image)
		return digestBytes(raw)
	}
	w := sshRecoveryBootWitness{sshBootWitnessPurpose, original, strings.Repeat("1", 64), intent.Target, selection, strings.Repeat("2", 64), 1, "after", map[string]string{}, material}
	for k, v := range records {
		w.Records[k] = v
	}
	target := sshRecoveryBootTarget{Purpose: sshBootTargetPurpose, Boot: strings.Repeat("3", 64), Target: strings.Repeat("4", 64)}
	target.Witness = write(sshBootWitnessName, w)
	target.WitnessImage = records[sshBootWitnessName]
	write(sshBootTargetName, target)
	prove := func(want bool) {
		t.Helper()
		_, err := readSSHRecoveryBootHistory(journal, sshPreparation{Schema: 1}, intent, records, original)
		if (err == nil) != want {
			t.Fatal("unexpected boot record verdict", want, err)
		}
	}
	prove(true)
	records[sshLegacyResumeName] = strings.Repeat("5", 64)
	prove(false)
	delete(records, sshLegacyResumeName)
	records[sshRuntimeRecoveryPhase(1, false)] = strings.Repeat("6", 64)
	prove(false)
	records[sshRuntimeRecoveryPhase(1, false)] = w.Records[sshRuntimeRecoveryPhase(1, false)]
	if err := os.Rename(f.path(sshJournalDirectory+"/"+sshBootWitnessName), f.path("/saved-witness")); err != nil {
		t.Fatal(err)
	}
	write(sshBootWitnessName, w)
	prove(false)
	target.WitnessImage = records[sshBootWitnessName]
	target.Boot = w.Boot
	write(sshBootTargetName, target)
	prove(false)
	target.Boot = strings.Repeat("3", 64)
	target.Target = w.Target
	write(sshBootTargetName, target)
	prove(false)
	delete(records, sshBootTargetName)
	w.TargetMaterial = []byte("invented after the old daemon exited")
	write(sshBootWitnessName, w)
	prove(false)
	if restoredSSHRecordVersion(1, sshBootTargetName) || restoredSSHRecordVersion(1, sshBootWitnessName) {
		t.Fatal("file-only retirement adopted a boot record")
	}
}

func TestSSHRecoveryBootRefusesV4WithoutChangingHistory(t *testing.T) {
	_, plan, deps, journal := runtimeRecoveryFixture(t, false, false)
	before, err := observeSSHRuntimeRecoveryRecords(journal)
	if err != nil {
		t.Fatal(err)
	}
	calls, closes := 0, 0
	req := sshRecoveryBootRequest{}
	_, err = recoverSSHWithBootReview(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, "", deps.run, deps.checkParser, runtimeRecoveryBinder(t, journal, &calls, &closes), sshPublicationDefaults(), &req)
	if err == nil || calls != 0 || req.summary.ApprovalSHA256 != "" {
		t.Fatal("V4 obtained V3 boot authority", err)
	}
	if err := recheckSSHRuntimeRecoveryRecords(journal, before); err != nil {
		t.Fatal(err)
	}
}
