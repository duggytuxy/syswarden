//go:build linux && amd64

package system

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestAPKRemovalFirstHookJournalRequiresHeldPhaseBeforeRestoration(t *testing.T) {
	scope := apkPreparationDataScope()
	scope.Purpose = apkRemovalFirstHookPurpose
	var state apkRemovalPreparationJournalState
	for i, item := range scope.Images {
		original := item.Original
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fence-intent", Index: i, Image: &original}); err != nil {
			t.Fatal(err)
		}
		fenced := original
		fenced.Identity.Mode = item.FencedMode
		fenced.Identity.ChangedSec++
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fenced", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
	}
	fenced := state.imageRows[2]
	for _, operation := range []string{"restore-intent", "terminal"} {
		copy := state
		if err := copy.advance(scope, apkRemovalPreparationJournalRequest{Operation: operation, Index: 2, Image: &fenced}); err == nil {
			t.Fatal("image fence alone supplied first-hook phase", operation)
		}
	}
	intent := apkRemovalFirstHookIntent{Challenge: strings.Repeat("a", 64)}
	request := apkRemovalPreparationJournalRequest{Operation: "first-hook-intent", Index: -1, FirstHookIntent: &intent}
	if err := state.advance(scope, request); err != nil {
		t.Fatal(err)
	}
	copy := state
	if err := copy.advance(scope, request); err == nil {
		t.Fatal("repeated advancement intent accepted")
	}
	held := apkRemovalFirstHookHeld{Binding: apkRemovalFirstHookBinding{Intent: intent}}
	if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "first-hook-held", Index: -1, FirstHookHeld: &held}); err != nil {
		t.Fatal(err)
	}
	for i := 2; i >= 0; i-- {
		fenced := state.imageRows[i]
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restore-intent", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
		restored := fenced
		restored.Identity.Mode = scope.Images[i].Original.Identity.Mode
		restored.Identity.ChangedSec++
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restored", Index: i, Image: &restored}); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err != nil {
		t.Fatal(err)
	}
	// Data sequencing never creates live original owners or publication authority.
	writer := &apkRemovalPreparationStore{scope: scope, state: state}
	if err := writer.validateFirstHookProgress(context.Background(), request); err == nil {
		t.Fatal("detached phase data became actual producer authority")
	}
	legacy := scope
	legacy.Purpose = apkRemovalAbsentImagePurpose
	if err := state.advance(legacy, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
		t.Fatal("prospective first-hook state entered historical generation")
	}
}
func TestAPKRemovalFirstHookJournalSeparatesAllWireGenerations(t *testing.T) {
	legacy := apkPreparationDataScope()
	legacy.Purpose = apkRemovalAbsentImagePurpose
	prospective := legacy
	prospective.Purpose = apkRemovalFirstHookPurpose
	a, b, c, d := apkRemovalPreparationSchemas(legacy)
	w, x, y, z := apkRemovalPreparationSchemas(prospective)
	if a == w || b == x || c == y || d == z || apkRemovalPreparationTerminalSequence(legacy) != 14 || apkRemovalPreparationTerminalSequence(prospective) != 16 {
		t.Fatal("prospective schemas reuse historical meaning")
	}
	head := apkRemovalPreparationHead{Schema: d, Transaction: "attempt-" + strings.Repeat("a", 64), Sequence: 1, ReceiptSHA256: strings.Repeat("b", 64)}
	raw, err := apkExecutionJSON(head)
	if err != nil {
		t.Fatal(err)
	}
	second := head
	second.Schema = z
	second.Sequence = 2
	second.PreviousSHA256 = head.ReceiptSHA256
	second.ReceiptSHA256 = strings.Repeat("c", 64)
	tail, err := apkExecutionJSON(second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAPKRemovalPreparationHeads(append(raw, tail...)); err == nil {
		t.Fatal("mixed v1/v2 head chain accepted")
	}
	request := apkRetirementRequest{Schema: apkFirstHookRetirementRequestSchema, Operation: "retire-terminal", Challenge: strings.Repeat("d", 64), Transaction: head.Transaction, JournalSequence: 16, JournalTail: strings.Repeat("e", 64), ScopeSHA256: strings.Repeat("f", 64)}
	if err := validateAPKRetirementRequest(request); err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{apkRetirementRequestSchema, apkNoEffectRetirementRequestSchema, apkPrefixRetirementRequestSchema} {
		copy := request
		copy.Schema = schema
		if err := validateAPKRetirementRequest(copy); err == nil {
			t.Fatal("prospective16 entered historical retirement", schema)
		}
	}
}
func TestAPKRemovalFirstHookInsertionPreservesOriginalInventory(t *testing.T) {
	before := apkNativeHookProposal{Entries: []apkTransitionHostEntry{{Path: apkTransitionGateDirectory, Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: 0040755, Links: 2, Size: 4096}}}}
	gate := apkTransitionHostEntry{Path: apkTransitionGateDirectory + "/" + apkRemovalGateName, Identity: apkTransitionIdentity{Device: 1, Inode: 3, Mode: 0100755, Links: 1}, Content: []byte("actual gate")}
	after := apkNativeHookProposal{Entries: append(append([]apkTransitionHostEntry(nil), before.Entries...), gate)}
	after.Entries[0].Identity.ChangedSec = 1
	after.Entries[0].Identity.Size++
	if err := validateAPKRemovalFirstHookInsertion(before, after, gate); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mode", "links", "inode", "content", "extra", "missing"} {
		t.Run(name, func(t *testing.T) {
			copy := apkNativeHookProposal{Entries: append([]apkTransitionHostEntry(nil), after.Entries...)}
			switch name {
			case "mode":
				copy.Entries[0].Identity.Mode = 0040777
			case "links":
				copy.Entries[0].Identity.Links++
			case "inode":
				copy.Entries[0].Identity.Inode++
			case "content":
				copy.Entries[1].Content = []byte("foreign")
			case "extra":
				copy.Entries = append(copy.Entries, apkTransitionHostEntry{Path: "foreign"})
			case "missing":
				copy.Entries = copy.Entries[1:]
			}
			if err := validateAPKRemovalFirstHookInsertion(before, copy, gate); err == nil {
				t.Fatal("foreign mutation accepted")
			}
			if !reflect.DeepEqual(after.Entries[1], gate) {
				t.Fatal("fixture mutated original gate")
			}
		})
	}
}
