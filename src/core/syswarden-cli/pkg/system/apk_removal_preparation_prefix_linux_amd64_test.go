//go:build linux && amd64

package system

import (
	"context"
	"fmt"
	"strings"
	"syswarden-cli/pkg/preparationdebt"
	"testing"
)

func apkPrefixStateData(t *testing.T, count int) (apkRemovalPreparationScope, apkRemovalPreparationJournalState) {
	t.Helper()
	scope := apkPreparationDataScope()
	scope.Purpose = apkRemovalAbsentImagePurpose
	var old apkRemovalPreparationJournalState
	for i := 0; i < count; i++ {
		original := scope.Images[i].Original
		if err := old.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fence-intent", Index: i, Image: &original}); err != nil {
			t.Fatal(err)
		}
		fenced := original
		fenced.Identity.Mode = scope.Images[i].FencedMode
		fenced.Identity.ChangedSec++
		if err := old.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fenced", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
	}
	return scope, old
}
func TestAPKPrefixStateRequiresExactSettledReverseRecoveryData(t *testing.T) {
	for _, count := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			scope, old := apkPrefixStateData(t, count)
			state, err := newAPKPrefixState(scope, old)
			if err != nil {
				t.Fatal(err)
			}
			begin := apkPrefixRequest{Operation: "prefix-begin", Count: count, Index: -1, Images: state.rows}
			if err := state.advance(scope, begin); err != nil {
				t.Fatal(err)
			}
			for i := count - 1; i >= 0; i-- {
				request := apkPrefixRequest{Operation: "prefix-restore-intent", Count: count, Index: i, Images: state.rows}
				if err := state.advance(scope, request); err != nil {
					t.Fatal(err)
				}
				request.Operation = "prefix-restored"
				request.Images[i].Identity.Mode = scope.Images[i].Original.Identity.Mode
				request.Images[i].Identity.ChangedSec++
				if err := state.advance(scope, request); err != nil {
					t.Fatal(err)
				}
			}
			if err := state.advance(scope, apkPrefixRequest{Operation: "prefix-terminal", Count: count, Index: -1, Images: state.rows}); err != nil {
				t.Fatal(err)
			}
			if !state.terminal {
				t.Fatal("exact data chain lacked terminal")
			}
			if err := state.advance(scope, begin); err == nil {
				t.Fatal("terminal data replay accepted")
			}
			for i := count; i < 3; i++ {
				if state.rows[i] != scope.Images[i].Original || state.phases[i] != "untouched" {
					t.Fatal("suffix changed")
				}
			}
		})
	}
}
func TestAPKPrefixStateRefusesUnsettledAndForeignData(t *testing.T) {
	scope, original := apkPrefixStateData(t, 2)
	for _, name := range []string{"gap", "authorization", "restoration", "manager", "changed-content"} {
		t.Run(name, func(t *testing.T) {
			old := original
			switch name {
			case "gap":
				old.images[0] = ""
				old.imageRows[0] = nativeActivationRuntimeFile{}
			case "authorization":
				old.images[1] = "fence-authorized"
			case "restoration":
				old.images[1] = "restored"
			case "manager":
				old.managersAuthorized = true
			case "changed-content":
				old.imageRows[0].SHA256 = "changed"
			}
			if _, err := newAPKPrefixState(scope, old); err == nil {
				t.Fatal("unsettled prefix adopted")
			}
		})
	}
	state, err := newAPKPrefixState(scope, original)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.advance(scope, apkPrefixRequest{Operation: "prefix-begin", Count: 2, Index: -1, Images: state.rows}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"suffix", "forward-order", "wrong-mode", "changed-suffix", "early-terminal", "repeat-begin", "no-intent"} {
		t.Run(name, func(t *testing.T) {
			copy := state
			r := apkPrefixRequest{Operation: "prefix-restore-intent", Count: 2, Index: 1, Images: copy.rows}
			switch name {
			case "suffix":
				r.Index = 2
			case "forward-order":
				r.Index = 0
			case "wrong-mode":
				r.Images[1].Identity.Mode = 0100777
			case "changed-suffix":
				r.Images[2].Identity.ChangedSec++
			case "early-terminal":
				r.Operation = "prefix-terminal"
				r.Index = -1
			case "repeat-begin":
				r.Operation = "prefix-begin"
				r.Index = -1
			case "no-intent":
				r.Operation = "prefix-restored"
				r.Images[1].Identity.Mode = scope.Images[1].Original.Identity.Mode
			}
			if err := copy.advance(scope, r); err == nil {
				t.Fatal("invalid prefix progression accepted")
			}
		})
	}
}
func TestAPKPrefixProtocolCannotReconstructOriginalOwner(t *testing.T) {
	var j *apkRemovalPreparationJournal
	if err := j.BeginPrefixRecovery(context.Background(), nil); err == nil {
		t.Fatal("nil journal began recovery")
	}
	if count, err := j.prefixAcknowledged(nil, nil); err == nil || count != 0 {
		t.Fatal("nil journal supplied count")
	}
	if j.prefixTerminalAcknowledged(nil, nil) {
		t.Fatal("nil journal supplied terminal")
	}
	var w *apkRemovalPreparationStore
	if raw, err := w.handlePrefix(context.Background(), nil, nil, apkPrefixRequest{}); err == nil || raw != nil {
		t.Fatal("nil store issued recovery")
	}
}
func TestAPKPrefixRetirementDiskKeepsExactProfileInventory(t *testing.T) {
	for _, count := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			receipts := 3 + 4*count
			d := apkRetirementDiskFixtureCount(t, receipts)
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
			d.intent.Schema = preparationdebt.PrefixIntentSchema
			d.intent.PrefixCount = count
			d.intent.TerminalReceiptSHA256 = d.sourceFiles[fmt.Sprintf("%s/receipt-%06d.json", d.transaction, receipts)].sha
			ctx := context.Background()
			if err := d.initialize(ctx); err != nil {
				t.Fatal(err)
			}
			if len(d.intent.Objects) != receipts+2 {
				t.Fatal("wrong prefix archive inventory")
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
			if commit.Schema != preparationdebt.PrefixCommitSchema || commit.Outcome != "settled-prefix-restoration-archived" {
				t.Fatal("prefix disk outcome changed")
			}
		})
	}
}

// These request/response checks are data validation, never live ACK issuance.
func TestAPKPrefixRetirementPacketExactTerminalProfileData(t *testing.T) {
	for _, sequence := range []uint64{7, 11, 15} {
		t.Run(fmt.Sprint(sequence), func(t *testing.T) {
			request := apkRetirementRequest{Schema: apkPrefixRetirementRequestSchema, Operation: "retire-terminal", Challenge: strings.Repeat("a", 64), Transaction: "attempt-" + strings.Repeat("b", 64), JournalSequence: sequence, JournalTail: strings.Repeat("c", 64), ScopeSHA256: strings.Repeat("d", 64)}
			requestRaw, err := apkExecutionJSON(request)
			if err != nil {
				t.Fatal(err)
			}
			response := apkRetirementResponse{Schema: apkPrefixRetirementResponseSchema, Operation: request.Operation, Challenge: request.Challenge, RequestSHA256: apkTransitionDigest(requestRaw), Transaction: request.Transaction, ScopeSHA256: request.ScopeSHA256, IntentSHA256: strings.Repeat("e", 64), CommitSHA256: strings.Repeat("f", 64), CatalogHeadSHA256: strings.Repeat("0", 64), WriterConfirmed: true}
			raw, err := apkExecutionJSON(response)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAPKRetirementResponse(raw, request, requestRaw); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"full-schema", "no-effect-schema", "sequence", "other-prefix", "tail", "scope", "challenge"} {
				t.Run(name, func(t *testing.T) {
					changed := request
					switch name {
					case "full-schema":
						changed.Schema = apkRetirementRequestSchema
					case "no-effect-schema":
						changed.Schema = apkNoEffectRetirementRequestSchema
					case "sequence":
						changed.JournalSequence = 6
					case "other-prefix":
						changed.JournalSequence = 7
						if sequence == 7 {
							changed.JournalSequence = 15
						}
					case "tail":
						changed.JournalTail = strings.Repeat("1", 64)
					case "scope":
						changed.ScopeSHA256 = strings.Repeat("2", 64)
					case "challenge":
						changed.Challenge = strings.Repeat("3", 64)
					}
					changedRaw, err := apkExecutionJSON(changed)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := decodeAPKRetirementResponse(raw, changed, changedRaw); err == nil {
						t.Fatal("prefix response adopted another terminal generation")
					}
				})
			}
			response.Schema = apkRetirementResponseSchema
			foreign, err := apkExecutionJSON(response)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAPKRetirementResponse(foreign, request, requestRaw); err == nil {
				t.Fatal("full retirement response adopted prefix terminal")
			}
		})
	}
	for _, sequence := range []uint64{0, 1, 2, 3, 5, 6, 8, 10, 12, 14} {
		request := apkRetirementRequest{Schema: apkPrefixRetirementRequestSchema, Operation: "retire-terminal", Challenge: strings.Repeat("a", 64), Transaction: "attempt-" + strings.Repeat("b", 64), JournalSequence: sequence, JournalTail: strings.Repeat("c", 64), ScopeSHA256: strings.Repeat("d", 64)}
		if err := validateAPKRetirementRequest(request); err == nil {
			t.Fatal("nonterminal prefix sequence admitted")
		}
	}
}
