//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"errors"
)

const NoEffectIntentSchema = "syswarden-apk-preparation-no-effect-retirement-intent/v1"
const NoEffectCommitSchema = "syswarden-apk-preparation-no-effect-retirement-commit/v1"

type archivedNoEffectRequest struct {
	Schema         string   `json:"schema"`
	Operation      string   `json:"operation"`
	Challenge      string   `json:"challenge"`
	Sequence       uint64   `json:"sequence"`
	PreviousSHA256 string   `json:"previous_sha256"`
	Images         [3]image `json:"images"`
}
type archivedNoEffectReceipt struct {
	Schema             string                  `json:"schema"`
	Transaction        string                  `json:"transaction"`
	Sequence           uint64                  `json:"sequence"`
	PreviousSHA256     string                  `json:"previous_sha256"`
	ScopeSHA256        string                  `json:"scope_sha256"`
	Original           archivedOriginal        `json:"original_snapshot"`
	Request            archivedNoEffectRequest `json:"request"`
	Outcome            string                  `json:"outcome"`
	NativeResume       bool                    `json:"native_resume"`
	PackageErase       bool                    `json:"package_erase"`
	HookAcknowledgment bool                    `json:"hook_acknowledgment"`
}

// No-effect retirement is a separate exact two-receipt outcome. It cannot
// stand in for the fourteen-receipt full restoration contract or authorize work.
func validateNoEffectArchiveChain(intent Intent, head []byte, receipts [][]byte) error {
	if intent.Schema != NoEffectIntentSchema || len(receipts) != 2 || len(head) == 0 || head[len(head)-1] != '\n' {
		return errors.New("APK no-effect archive requires its distinct exact two-receipt profile")
	}
	lines := bytes.Split(head[:len(head)-1], []byte{'\n'})
	if len(lines) != 2 {
		return errors.New("APK no-effect archive head differs")
	}
	var first archivedReceipt
	var terminal archivedNoEffectReceipt
	if err := errors.Join(canonical(receipts[0], &first), canonical(receipts[1], &terminal)); err != nil {
		return err
	}
	previous := ""
	for i, raw := range receipts {
		var h archivedHead
		if err := canonical(append(append([]byte(nil), lines[i]...), '\n'), &h); err != nil {
			return err
		}
		if h.Schema != "syswarden-apk-removal-preparation-head/v1" || h.Transaction != intent.Transaction || h.Sequence != uint64(i+1) || h.PreviousSHA256 != previous || h.ReceiptSHA256 != Digest(raw) {
			return errors.New("APK no-effect archive head was detached or reordered")
		}
		previous = Digest(raw)
	}
	request := first.Request
	if first.Schema != "syswarden-apk-removal-preparation-receipt/v1" || first.Transaction != intent.Transaction || first.Sequence != 1 || first.PreviousSHA256 != "" || first.ScopeSHA256 != intent.ScopeSHA256 || first.TerminalRestoration || first.NativeResume || first.PackageErase || first.HookAcknowledgment || request.Schema != "syswarden-apk-removal-preparation-request/v1" || request.Sequence != 1 || request.PreviousSHA256 != "" || request.Operation != "intent" || request.Index != -1 || request.Invocation == nil || len(request.Scope) == 0 || request.Image != nil || len(request.Manager) != 0 || !hashPattern.MatchString(request.Challenge) {
		return errors.New("APK no-effect archive lacks its exact original initial intent")
	}
	var scope archivedScope
	scopeRaw := append(append([]byte(nil), request.Scope...), '\n')
	if err := canonical(scopeRaw, &scope); err != nil {
		return err
	}
	if Digest(scopeRaw) != intent.ScopeSHA256 || scope.Schema != "syswarden-apk-removal-preparation-scope/v1" || scope.Purpose != "absent-service-image-fence-and-exact-restoration" || scope.NativeResume || scope.PackageErase || scope.HookAcknowledgment || len(scope.Images) != 3 {
		return errors.New("APK no-effect archive changed its original effect scope")
	}
	if err := validateBindings(scope, *request.Invocation, first.Original, intent.ScopeSHA256); err != nil {
		return err
	}
	if terminal.Schema != "syswarden-apk-preparation-no-effect-receipt/v1" || terminal.Transaction != intent.Transaction || terminal.Sequence != 2 || terminal.PreviousSHA256 != Digest(receipts[0]) || terminal.ScopeSHA256 != intent.ScopeSHA256 || terminal.Original != first.Original || terminal.Outcome != "unchanged-images-no-effects" || terminal.NativeResume || terminal.PackageErase || terminal.HookAcknowledgment {
		return errors.New("APK no-effect terminal changed its exact original attempt")
	}
	n := terminal.Request
	if n.Schema != "syswarden-apk-preparation-no-effect-request/v1" || n.Operation != "no-effect-terminal" || n.Sequence != 2 || n.PreviousSHA256 != Digest(receipts[0]) || !hashPattern.MatchString(n.Challenge) || n.Challenge == request.Challenge {
		return errors.New("APK no-effect terminal repeats or detaches its original initial receipt")
	}
	paths := []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"}
	for i, want := range scope.Images {
		id := want.Original.Identity
		if want.Path != paths[i] || want.FencedMode != 0100640 || id.Mode != 0100750 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Device == 0 || id.Inode == 0 || id.Size <= 0 || !hashPattern.MatchString(want.Original.SHA256) || n.Images[i] != want.Original {
			return errors.New("APK no-effect terminal does not retain the exact unchanged original images")
		}
	}
	if previous != intent.TerminalReceiptSHA256 {
		return errors.New("APK no-effect terminal differs from its retirement intent")
	}
	return nil
}
