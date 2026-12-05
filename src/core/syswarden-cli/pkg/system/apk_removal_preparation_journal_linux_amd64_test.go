//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAPKPreparationPeerRechecksItsOwnBootstrap(t *testing.T) {
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		t.Fatal(err)
	}
	b := &apkRemovalGuardedSupervisorBootstrap{
		supervisor:  apkNativeProcess{PID: os.Getpid()},
		keeper:      apkNativeProcess{PID: os.Getppid(), Start: 1},
		startup:     &apkRemovalStartupCustody{},
		preparation: &apkRemovalPreparationRecord{DeadlineBootNano: now + int64(time.Minute)},
	}
	b.owner, b.packet.Keeper = b, b.keeper
	// Cancellation must reach the actual peer check before it inspects this
	// placeholder descriptor. This fixture never grants live custody.
	b.keeperHandle, err = os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer b.keeperHandle.Close()
	stop := &apkRemovalFamilyLockStop{family: &apkRemovalFamilyController{}, supervisor: b.supervisor}
	stop.state = &apkRemovalFamilyLockStopState{owner: stop}
	r := &apkRemovalSupervisorOriginal{bootstrap: b, stop: stop, retained: true}
	r.owner, b.original = r, r
	w := &apkRemovalPreparationStore{bootstrap: b, stop: stop}
	w.owner, b.preparationStore = w, w
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.checkPeer(ctx, false); !errors.Is(err, context.Canceled) {
		t.Fatal("original bootstrap did not recheck its current peer context", err)
	}
	other := &apkRemovalGuardedSupervisorBootstrap{original: r}
	other.owner, r.bootstrap = other, other
	if err := w.checkPeer(ctx, false); err == nil || !strings.Contains(err.Error(), "lacks its original snapshot") {
		t.Fatal("journal failed to reject the detached bootstrap association", err)
	}
}

// These are data-state rejection fixtures, never a fabricated live keeper,
// supervisor, ptrace owner, namespace publication or physical chmod success.
func apkPreparationDataScope() apkRemovalPreparationScope {
	scope := apkRemovalPreparationScope{Purpose: "temporary-execution-fence-and-exact-restoration", Images: make([]apkRemovalPreparationImage, 3)}
	for i, path := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		image := nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: uint64(i + 10), Mode: 0100750, Links: 1, Size: 128, ModifiedSec: 10, ChangedSec: 10}, SHA256: strings.Repeat("a", 64)}
		scope.Images[i] = apkRemovalPreparationImage{Path: path, Original: image, FencedMode: 0100640}
	}
	for _, name := range []string{"syswarden-core", "syswarden-firewall"} {
		scope.Services.Inputs = append(scope.Services.Inputs, apkRemovalDormantInput{Path: openRCWireGuardMutexDirectory + "/" + name, Kind: "absent"})
	}
	return scope
}
func apkPreparationDataManagers(t *testing.T, scope apkRemovalPreparationScope) apkRemovalPreparationJournalState {
	t.Helper()
	var state apkRemovalPreparationJournalState
	if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "manager-names", Index: -1}); err != nil {
		t.Fatal(err)
	}
	for i, input := range scope.Services.Inputs {
		row := apkRemovalManagerMutexRecord{Path: input.Path, Original: input, Held: apkTransitionIdentity{Device: 1, Inode: uint64(i + 20), Mode: 0100600, Links: 1}, Parent: apkTransitionIdentity{Device: 1, Inode: 5, Mode: 0040755, Links: 2}, MountID: 1, FDInfoSHA256: strings.Repeat("b", 64)}
		for _, operation := range []string{"manager-created", "manager-acquired"} {
			if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: operation, Index: i, Manager: &row}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return state
}
func TestAPKPreparationJournalDataNeverPromotesUnsettledEffects(t *testing.T) {
	scope := apkPreparationDataScope()
	state := apkPreparationDataManagers(t, scope)
	for i, image := range scope.Images {
		original := image.Original
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fence-intent", Index: i, Image: &original}); err != nil {
			t.Fatal(err)
		}
		// This single modeled pending-receipt state does not distinguish
		// physical interruption points. Actual chmod/fsync cut coverage is
		// excluded; no completion can be inferred from the intent alone.
		t.Run("unsettled-receipt-"+image.Path, func(t *testing.T) {
			pending := state
			if err := pending.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restore-intent", Index: i, Image: &original}); err == nil {
				t.Fatal("unsettled fence authorized restoration")
			}
			if err := pending.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
				t.Fatal("unsettled fence became terminal")
			}
		})
		fenced := original
		fenced.Identity.Mode = image.FencedMode
		fenced.Identity.ChangedSec++
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fenced", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
		changed := state
		if err := changed.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fenced", Index: i, Image: &fenced}); err == nil {
			t.Fatal("duplicate durable effect accepted")
		}
	}
	wrongOrder := state
	first := state.imageRows[0]
	if err := wrongOrder.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restore-intent", Index: 0, Image: &first}); err == nil {
		t.Fatal("restoration ignored reverse custody order")
	}
	for i := 2; i >= 0; i-- {
		fenced := state.imageRows[i]
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restore-intent", Index: i, Image: &fenced}); err != nil {
			t.Fatal(err)
		}
		unknown := state
		if err := unknown.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
			t.Fatal("mode-restored-but-unreceipted state became terminal")
		}
		restored := fenced
		restored.Identity.Mode = scope.Images[i].Original.Identity.Mode
		restored.Identity.ChangedSec++
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "restored", Index: i, Image: &restored}); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err == nil {
		t.Fatal("image restoration hid created manager-name debt")
	}
}

func TestAPKPreparationJournalDataRejectsOtherPhysicalEffects(t *testing.T) {
	scope := apkPreparationDataScope()
	state := apkPreparationDataManagers(t, scope)
	original := scope.Images[0].Original
	if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fence-intent", Index: 0, Image: &original}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*nativeActivationRuntimeFile){
		"other-inode":           func(v *nativeActivationRuntimeFile) { v.Identity.Inode++ },
		"other-device":          func(v *nativeActivationRuntimeFile) { v.Identity.Device++ },
		"other-bytes":           func(v *nativeActivationRuntimeFile) { v.SHA256 = strings.Repeat("c", 64) },
		"other-size":            func(v *nativeActivationRuntimeFile) { v.Identity.Size++ },
		"other-owner":           func(v *nativeActivationRuntimeFile) { v.Identity.UID++ },
		"other-links":           func(v *nativeActivationRuntimeFile) { v.Identity.Links++ },
		"modified-content-time": func(v *nativeActivationRuntimeFile) { v.Identity.ModifiedNS++ },
		"mode-expansion":        func(v *nativeActivationRuntimeFile) { v.Identity.Mode = 0100777 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			candidate.Identity.Mode = scope.Images[0].FencedMode
			change(&candidate)
			copy := state
			if err := copy.advance(scope, apkRemovalPreparationJournalRequest{Operation: "fenced", Index: 0, Image: &candidate}); err == nil {
				t.Fatal("other physical effect accepted")
			}
		})
	}
}

func TestAPKPreparationHeadRefusesTruncationReplayAndOtherSchema(t *testing.T) {
	transaction := "attempt-" + strings.Repeat("a", 64)
	one := apkRemovalPreparationHead{Schema: apkRemovalPreparationHeadSchema, Transaction: transaction, Sequence: 1, ReceiptSHA256: strings.Repeat("b", 64)}
	first, err := apkExecutionJSON(one)
	if err != nil {
		t.Fatal(err)
	}
	two := one
	two.Sequence = 2
	two.PreviousSHA256 = one.ReceiptSHA256
	two.ReceiptSHA256 = strings.Repeat("c", 64)
	second, err := apkExecutionJSON(two)
	if err != nil {
		t.Fatal(err)
	}
	intact := append(bytes.Clone(first), second...)
	if heads, err := decodeAPKRemovalPreparationHeads(intact); err != nil || len(heads) != 2 {
		t.Fatal(heads, err)
	}
	wrong := bytes.ReplaceAll(intact, []byte(apkRemovalPreparationHeadSchema), []byte(apkRemovalWitnessHeadSchema))
	for name, raw := range map[string][]byte{"partial": intact[:len(intact)-1], "replay": append(bytes.Clone(first), first...), "reordered": append(bytes.Clone(second), first...), "other-schema": wrong, "nul": append(bytes.Clone(intact), 0), "extra": append(bytes.Clone(intact), '\n')} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeAPKRemovalPreparationHeads(raw); err == nil {
				t.Fatal("invalid original head accepted")
			}
		})
	}
}

func TestAPKPreparationFixedNamespaceRemainsDebtWithoutMarkers(t *testing.T) {
	host := t.TempDir()
	for _, name := range []string{"var", "var/backups"} {
		if err := mkdirSystemTestAt(host, name, 0755); err != nil {
			t.Fatal(err)
		}
		if err := chmodSystemTestPathAt(host, name, 0755); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := refuseAPKRemovalPreparationDebtAt(ctx, host); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(host, apkRemovalPreparationRoot)
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := refuseAPKRemovalPreparationDebtAt(ctx, host); err == nil {
		t.Fatal("empty fixed namespace was adopted")
	}
	marker := filepath.Join(root, "terminal.json")
	if err := os.WriteFile(marker, []byte("{}\n"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := refuseAPKRemovalPreparationDebtAt(ctx, host); err == nil {
		t.Fatal("self-described terminal cleared debt")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := refuseAPKRemovalPreparationDebtAt(ctx, host); err == nil {
		t.Fatal("marker deletion promoted debt to absence")
	}
}

func TestAPKPreparationJournalHasNoDataOnlyIssuer(t *testing.T) {
	if _, err := newAPKRemovalPreparationStore(context.Background(), nil, nil); err == nil {
		t.Fatal("nil supervisor minted store")
	}
	if _, err := beginAPKRemovalPreparationJournal(context.Background(), nil, nil, apkRemovalPreparationScope{}); err == nil {
		t.Fatal("nil consumer minted journal")
	}
	var journal apkRemovalPreparationJournal
	if err := journal.FinishRestoration(context.Background(), nil); err == nil {
		t.Fatal("zero journal finalized restoration")
	}
	if err := journal.DrainBeforeAbort(context.Background(), nil); err == nil {
		t.Fatal("zero journal settled another response")
	}
}
