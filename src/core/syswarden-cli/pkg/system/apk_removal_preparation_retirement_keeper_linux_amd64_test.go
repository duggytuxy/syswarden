//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Pure packet fixtures test bindings only. A successful decoder does not
// construct a pending packet owner or grant durable/acknowledged disposition.
func TestAPKRetirementResponseExactOriginalGenerationData(t *testing.T) {
	request := apkRetirementRequest{Schema: apkRetirementRequestSchema, Operation: "retire-terminal", Challenge: strings.Repeat("a", 64), Transaction: "attempt-" + strings.Repeat("b", 64), JournalSequence: 14, JournalTail: strings.Repeat("c", 64), ScopeSHA256: strings.Repeat("d", 64)}
	requestRaw, err := apkExecutionJSON(request)
	if err != nil {
		t.Fatal(err)
	}
	response := apkRetirementResponse{Schema: apkRetirementResponseSchema, Operation: request.Operation, Challenge: request.Challenge, RequestSHA256: apkTransitionDigest(requestRaw), Transaction: request.Transaction, ScopeSHA256: request.ScopeSHA256, IntentSHA256: strings.Repeat("e", 64), CommitSHA256: strings.Repeat("f", 64), CatalogHeadSHA256: strings.Repeat("0", 64), WriterConfirmed: true}
	raw, err := apkExecutionJSON(response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAPKRetirementResponse(raw, request, requestRaw); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*apkRetirementResponse){
		"schema":      func(v *apkRetirementResponse) { v.Schema += "other" },
		"operation":   func(v *apkRetirementResponse) { v.Operation = "terminal" },
		"challenge":   func(v *apkRetirementResponse) { v.Challenge = strings.Repeat("1", 64) },
		"request":     func(v *apkRetirementResponse) { v.RequestSHA256 = strings.Repeat("2", 64) },
		"transaction": func(v *apkRetirementResponse) { v.Transaction = "attempt-" + strings.Repeat("3", 64) },
		"scope":       func(v *apkRetirementResponse) { v.ScopeSHA256 = strings.Repeat("4", 64) },
		"intent":      func(v *apkRetirementResponse) { v.IntentSHA256 = "" },
		"commit":      func(v *apkRetirementResponse) { v.CommitSHA256 = "invalid" },
		"head":        func(v *apkRetirementResponse) { v.CatalogHeadSHA256 = "" },
		"unconfirmed": func(v *apkRetirementResponse) { v.WriterConfirmed = false },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			v := response
			mutate(&v)
			bad, e := apkExecutionJSON(v)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := decodeAPKRetirementResponse(bad, request, requestRaw); e == nil {
				t.Fatal("unbound response accepted")
			}
		})
	}
	for _, name := range []string{"tail", "sequence", "schema", "operation", "challenge", "transaction", "scope"} {
		t.Run("request-"+name, func(t *testing.T) {
			changed := request
			switch name {
			case "tail":
				changed.JournalTail = strings.Repeat("1", 64)
			case "sequence":
				changed.JournalSequence = 13
			case "schema":
				changed.Schema = "other"
			case "operation":
				changed.Operation = "intent"
			case "challenge":
				changed.Challenge = ""
			case "transaction":
				changed.Transaction = "other"
			case "scope":
				changed.ScopeSHA256 = strings.Repeat("2", 64)
			}
			changedRaw, e := apkExecutionJSON(changed)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := decodeAPKRetirementResponse(raw, changed, changedRaw); e == nil {
				t.Fatal("response replayed across request generation")
			}
			if _, e := decodeAPKRetirementResponse(raw, changed, requestRaw); e == nil {
				t.Fatal("detached request structure accepted")
			}
		})
	}
	for _, bad := range [][]byte{nil, []byte("null\n"), append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte(`"writer_confirmed":true`), []byte(`"writer_confirmed":true,"unknown":1`), 1)} {
		if _, err := decodeAPKRetirementResponse(bad, request, requestRaw); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
}

func TestAPKRetirementCannotIssueFromZeroCopiedOrDecodedOwners(t *testing.T) {
	ctx := context.Background()
	if err := validateAPKAbsentImageRetirementFirstEntry(ctx, nil, apkRemovalPreparationScope{}); err == nil {
		t.Fatal("data-only first-entry prerequisite admitted")
	}
	var nilStore *apkRemovalPreparationStore
	stores := []*apkRemovalPreparationStore{nilStore, {}, {terminal: true}}
	original := &apkRemovalPreparationStore{}
	original.owner = original
	copied := &apkRemovalPreparationStore{owner: original}
	stores = append(stores, copied)
	for _, store := range stores {
		if raw, err := store.retireTerminal(ctx, nil, nil, apkRetirementRequest{}); err == nil || raw != nil {
			t.Fatal("unissued store returned retirement bytes")
		}
	}
	var nilJournal *apkRemovalPreparationJournal
	journals := []*apkRemovalPreparationJournal{nilJournal, {}, {terminal: true, sequence: 14}}
	originalJournal := &apkRemovalPreparationJournal{}
	originalJournal.owner = originalJournal
	copiedJournal := &apkRemovalPreparationJournal{owner: originalJournal}
	journals = append(journals, copiedJournal)
	for _, journal := range journals {
		if err := journal.RetireTerminal(ctx, nil); err == nil {
			t.Fatal("unissued keeper journal sent retirement")
		}
		if value, err := journal.retirementDisposition(nil, nil); err == nil || value != apkRemovalRetirementNotRequested {
			t.Fatal("unissued owner supplied disposition")
		}
	}
	raw, err := apkExecutionJSON(apkRetirementRequest{Schema: apkRetirementRequestSchema})
	if err != nil {
		t.Fatal(err)
	}
	if response, err := handleAPKRetirementRequest(ctx, nil, nil, raw); err == nil || response != nil {
		t.Fatal("decoded packet adopted supervisor authority")
	}
}
