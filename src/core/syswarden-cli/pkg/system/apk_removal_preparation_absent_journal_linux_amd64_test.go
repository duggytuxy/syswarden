//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAPKAbsentImageRetirementRefusesOtherProfilesBeforeClaim(t *testing.T) {
	for _, purpose := range []string{"", "temporary-execution-fence-and-exact-restoration", "other-profile"} {
		t.Run(purpose, func(t *testing.T) {
			c := &apkRemovalConsumerCustody{}
			scope := apkRemovalPreparationScope{Purpose: purpose}
			// An unsupported profile refuses before consulting any host owner.
			if err := preflightAPKAbsentImageRetirement(nil, c, scope); !errors.Is(err, errAPKAbsentImageRetirementUnavailable) || c.preparation != nil { //nolint:staticcheck // SA1012: An unsupported profile must refuse before it inspects the missing caller context.
				t.Fatal("unsupported profile passed its pre-effect gate", err)
			}
		})
	}
	var journal *apkRemovalPreparationJournal
	if err := journal.RetireTerminal(context.Background(), nil); err == nil {
		t.Fatal(err)
	}
	if _, err := journal.retirementDisposition(nil, nil); err == nil {
		t.Fatal("Nil journal supplied retirement disposition")
	}
}

func TestAPKAbsentImageJournalDataRequiresDistinctExactProfile(t *testing.T) {
	scope := apkPreparationDataScope()
	scope.Purpose = "absent-service-image-fence-and-exact-restoration"
	var state apkRemovalPreparationJournalState
	for _, operation := range []string{"manager-names", "manager-created", "manager-acquired", "terminal"} {
		copy := state
		if err := copy.advance(scope, apkRemovalPreparationJournalRequest{Operation: operation, Index: -1}); err == nil {
			t.Fatal("Unsupported early operation accepted", operation)
		}
	}
	for i, item := range scope.Images {
		original := item.Original
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fence-intent", Index: i, Image: &original}); err != nil {
			t.Fatal(err)
		}
		copy := state
		if err := copy.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
			t.Fatal("Pending fence became terminal")
		}
		fenced := original
		fenced.Identity.Mode = item.FencedMode
		fenced.Identity.ChangedSec++
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fenced", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 2; i >= 0; i-- {
		fenced := state.imageRows[i]
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restore-intent", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
		copy := state
		if err := copy.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
			t.Fatal("Restoration without a durable receipt became terminal")
		}
		restored := fenced
		restored.Identity.Mode = scope.Images[i].Original.Identity.Mode
		restored.Identity.ChangedSec++
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restored", Index: i, Image: &restored}); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err != nil {
		t.Fatal("Complete data-only absent-image chain was rejected", err)
	}
	legacy := scope
	legacy.Purpose = "temporary-execution-fence-and-exact-restoration"
	if err := state.advance(legacy, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
		t.Fatal("Image-only data supplied missing legacy manager restoration")
	}
	manager := apkPreparationDataManagers(t, apkPreparationDataScope())
	if err := manager.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
		t.Fatal("Existing manager debt became an image-only terminal")
	}
	unknown := scope
	unknown.Purpose = "other-profile"
	if err := state.advance(unknown, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
		t.Fatal("Unknown profile became terminal")
	}
}

func TestAPKAbsentImageRetirementRequiresActualUnusedCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	refused := &apkRemovalConsumerCustody{}
	refused.owner = refused
	copied := &apkRemovalConsumerCustody{owner: refused}
	for name, c := range map[string]*apkRemovalConsumerCustody{"nil": nil, "zero": {}, "unissued": refused, "copied": copied, "closed": {closed: true}} {
		t.Run(name, func(t *testing.T) {
			err := preflightAPKAbsentImageRetirement(ctx, c, apkRemovalPreparationScope{Purpose: apkRemovalAbsentImagePurpose})
			if err == nil || errors.Is(err, errAPKAbsentImageRetirementUnavailable) {
				t.Fatal("absent-image scope bypassed actual first-entry custody", err)
			}
			if c != nil && c.preparation != nil {
				t.Fatal("refused owner acquired a preparation")
			}
		})
	}
}
