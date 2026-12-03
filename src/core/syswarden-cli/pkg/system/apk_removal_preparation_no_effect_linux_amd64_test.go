//go:build linux && amd64

package system

import (
	"context"
	"fmt"
	"strings"
	"syswarden-cli/pkg/preparationdebt"
	"testing"
)

func TestAPKNoEffectRecoveryRequiresOriginalOwners(t *testing.T) {
	var journal *apkRemovalPreparationJournal
	if err := journal.FinishNoEffect(context.Background(), nil); err == nil {
		t.Fatal("nil journal published no-effect")
	}
	if journal.noEffectAcknowledged(nil, nil) {
		t.Fatal("nil journal supplied acknowledgment")
	}
	original := &apkRemovalPreparationJournal{}
	original.owner = original
	copied := &apkRemovalPreparationJournal{owner: original, sequence: 1}
	if err := copied.FinishNoEffect(context.Background(), nil); err == nil {
		t.Fatal("copied journal published no-effect")
	}
	var store *apkRemovalPreparationStore
	if raw, err := store.finishNoEffect(context.Background(), nil, nil, apkNoEffectRequest{}); err == nil || raw != nil {
		t.Fatal("nil store published no-effect")
	}
	raw, err := apkExecutionJSON(apkNoEffectRequest{Schema: apkNoEffectRequestSchema})
	if err != nil {
		t.Fatal(err)
	}
	if response, err := handleAPKNoEffectRequest(context.Background(), nil, nil, raw); err == nil || response != nil {
		t.Fatal("decoded no-effect request constructed supervisor custody")
	}
}
func TestAPKNoEffectRetirementPacketCannotReplaceFullProfile(t *testing.T) {
	request := apkRetirementRequest{Schema: apkNoEffectRetirementRequestSchema, Operation: "retire-terminal", Challenge: strings.Repeat("a", 64), Transaction: "attempt-" + strings.Repeat("b", 64), JournalSequence: 2, JournalTail: strings.Repeat("c", 64), ScopeSHA256: strings.Repeat("d", 64)}
	if err := validateAPKRetirementRequest(request); err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(request)
	if err != nil {
		t.Fatal(err)
	}
	response := apkRetirementResponse{Schema: apkNoEffectRetirementResponseSchema, Operation: request.Operation, Challenge: request.Challenge, RequestSHA256: apkTransitionDigest(raw), Transaction: request.Transaction, ScopeSHA256: request.ScopeSHA256, IntentSHA256: strings.Repeat("e", 64), CommitSHA256: strings.Repeat("f", 64), CatalogHeadSHA256: strings.Repeat("0", 64), WriterConfirmed: true}
	responseRaw, err := apkExecutionJSON(response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAPKRetirementResponse(responseRaw, request, raw); err != nil {
		t.Fatal(err)
	}
	response.Schema = apkRetirementResponseSchema
	responseRaw, err = apkExecutionJSON(response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAPKRetirementResponse(responseRaw, request, raw); err == nil {
		t.Fatal("full restoration ACK substituted for no-effect")
	}
	request.Schema = apkRetirementRequestSchema
	if err := validateAPKRetirementRequest(request); err == nil {
		t.Fatal("two receipts supplied full restoration profile")
	}
	request.Schema = apkNoEffectRetirementRequestSchema
	request.JournalSequence = 14
	if err := validateAPKRetirementRequest(request); err == nil {
		t.Fatal("full chain supplied no-effect profile")
	}
}

func TestAPKNoEffectRetirementDiskExactShortInventory(t *testing.T) {
	d := apkRetirementDiskFixture(t)
	for i := 3; i <= 14; i++ {
		name := fmt.Sprintf("%s/receipt-%06d.json", d.transaction, i)
		row := d.sourceFiles[name]
		if err := row.file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := d.source.root.Remove(name); err != nil {
			t.Fatal(err)
		}
		delete(d.sourceFiles, name)
	}
	info, err := d.transactionDirectory.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	d.transactionIdentity = apkRetirementDirectoryIdentity(info)
	info, err = d.source.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	d.sourceIdentity = apkRetirementDirectoryIdentity(info)
	d.intent.Schema = preparationdebt.NoEffectIntentSchema
	d.intent.TerminalReceiptSHA256 = d.sourceFiles[d.transaction+"/receipt-000002.json"].sha
	ctx := context.Background()
	if err := d.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if len(d.intent.Objects) != 4 {
		t.Fatal("no-effect archive retained wrong object count")
	}
	if err := d.archive(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.commit(ctx); err != nil {
		t.Fatal(err)
	}
	var commit preparationdebt.Commit
	if err := decodeAPKTransitionJSON(d.records["entry-000001/commit.json"].raw, &commit); err != nil {
		t.Fatal(err)
	}
	if commit.Schema != preparationdebt.NoEffectCommitSchema || commit.Outcome != "no-effect-abort-archived" {
		t.Fatal("no-effect disk profile became full restoration")
	}
}
