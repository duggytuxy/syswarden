//go:build linux && amd64

package system

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func apkRemovalWitnessReturnTokenFixture() *apkRemovalSupervisorReturn {
	r := &apkRemovalSupervisorReturn{}
	r.shared = &apkRemovalSupervisorReturnState{owner: r}
	return r
}

func TestAPKRemovalManagerWitnessClaimRejectsCopiesAndReplay(t *testing.T) {
	r := apkRemovalWitnessReturnTokenFixture()
	copy := *r
	if err := claimAPKRemovalManagerWitnessIntent(&copy); err == nil {
		t.Fatal("return copy consumed original manager witness authority")
	}
	if r.shared.managerIntentAttempted {
		t.Fatal("foreign return copy consumed the original claim")
	}
	if err := claimAPKRemovalManagerWitnessIntent(r); err != nil {
		t.Fatal(err)
	}
	if err := claimAPKRemovalManagerWitnessIntent(r); err == nil {
		t.Fatal("manager witness attempt was replayed")
	}
	if r.shared.commitAttempted || r.shared.commit != nil || r.shared.sequence != 0 {
		t.Fatal("intent claim fabricated a commit or durable receipt")
	}
}

func TestAPKRemovalManagerWitnessRefusalRetainsConsumedOriginalAttempt(t *testing.T) {
	for _, kind := range []string{"missing-manager", "copied-manager", "missing-return", "failed-return"} {
		t.Run(kind, func(t *testing.T) {
			o := &apkRemovalPretransactionManager{}
			o.producerState = &apkRemovalArchivalProducerState{owner: o, used: true}
			r := apkRemovalWitnessReturnTokenFixture()
			switch kind {
			case "copied-manager":
				o = &apkRemovalPretransactionManager{producerState: o.producerState}
			case "missing-return":
				r = nil
			case "failed-return":
				r.shared.failed = true
			}
			response, err := o.RetainSupervisorWitness(t.Context(), r)
			if err == nil || response != (apkRemovalWitnessResponse{}) || !o.failed {
				t.Fatal("incomplete or copied owner obtained supervisor evidence")
			}
			if r != nil && kind != "failed-return" && !r.shared.managerIntentAttempted {
				t.Fatal("refusal did not consume the actual return attempt")
			}
			if r != nil && (r.shared.sequence != 0 || r.shared.commitAttempted || r.shared.commit != nil) {
				t.Fatal("refused original intent gained commit or response authority")
			}
		})
	}
}

func TestAPKRemovalManagerWitnessReadsOriginalHeldLeafOnly(t *testing.T) {
	parent := t.TempDir()
	journal, err := openAPKRemovalKeeperJournalDirectory(t.Context(), filepath.Join(parent, "producer"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	raw := []byte("{\"synthetic\":\"immutable producer leaf\"}\n")
	if err := journal.publish(t.Context(), "intent.json", bytes.NewReader(raw), int64(len(raw))); err != nil {
		t.Fatal(err)
	}
	if err := journal.capture("intent.json", apkTransitionDigest(raw), apkRemovalManagerReceiptLimit); err != nil {
		t.Fatal(err)
	}
	got, err := readAPKRemovalWitnessOwnedLeaf(t.Context(), journal, "intent.json")
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("held original leaf could not be read", err)
	}
	path := filepath.Join(journal.path, "intent.json")
	if err := os.Rename(path, filepath.Join(t.TempDir(), "original-retained")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0400); err != nil {
		t.Fatal(err)
	}
	if got, err := readAPKRemovalWitnessOwnedLeaf(t.Context(), journal, "intent.json"); err == nil || got != nil {
		t.Fatal("same-byte replacement substituted for the original descriptor")
	}
	if got, err := readAPKRemovalWitnessOwnedLeaf(t.Context(), journal, "original.json"); err == nil || got != nil {
		t.Fatal("caller-selected original leaf became supervisor source authority")
	}
}
