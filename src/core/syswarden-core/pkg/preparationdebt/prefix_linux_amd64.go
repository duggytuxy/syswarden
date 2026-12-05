//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"errors"
)

const PrefixIntentSchema = "syswarden-apk-preparation-prefix-retirement-intent/v1"
const PrefixCommitSchema = "syswarden-apk-preparation-prefix-retirement-commit/v1"

type archivedPrefixRequest struct {
	Schema         string   `json:"schema"`
	Operation      string   `json:"operation"`
	Challenge      string   `json:"challenge"`
	Sequence       uint64   `json:"sequence"`
	PreviousSHA256 string   `json:"previous_sha256"`
	Count          int      `json:"count"`
	Index          int      `json:"index"`
	Images         [3]image `json:"images"`
}
type archivedPrefixReceipt struct {
	Schema              string                `json:"schema"`
	Transaction         string                `json:"transaction"`
	Sequence            uint64                `json:"sequence"`
	PreviousSHA256      string                `json:"previous_sha256"`
	ScopeSHA256         string                `json:"scope_sha256"`
	Original            archivedOriginal      `json:"original_snapshot"`
	Request             archivedPrefixRequest `json:"request"`
	TerminalRestoration bool                  `json:"terminal_restoration"`
	NativeResume        bool                  `json:"native_resume"`
	PackageErase        bool                  `json:"package_erase"`
	HookAcknowledgment  bool                  `json:"hook_acknowledgment"`
}

func validatePrefixArchiveChain(intent Intent, head []byte, receipts [][]byte) error {
	k := intent.PrefixCount
	if intent.Schema != PrefixIntentSchema || k < 1 || k > 3 || len(receipts) != 3+4*k || len(head) == 0 || head[len(head)-1] != '\n' {
		return errors.New("APK prefix archive requires its exact distinct seven, eleven or fifteen receipt profile")
	}
	lines := bytes.Split(head[:len(head)-1], []byte{'\n'})
	if len(lines) != len(receipts) {
		return errors.New("APK prefix archive head count differs")
	}
	var first archivedReceipt
	if err := canonical(receipts[0], &first); err != nil {
		return err
	}
	r := first.Request
	if first.Schema != "syswarden-apk-removal-preparation-receipt/v1" || first.Transaction != intent.Transaction || first.Sequence != 1 || first.PreviousSHA256 != "" || first.ScopeSHA256 != intent.ScopeSHA256 || first.TerminalRestoration || first.NativeResume || first.PackageErase || first.HookAcknowledgment || r.Schema != "syswarden-apk-removal-preparation-request/v1" || r.Operation != "intent" || r.Sequence != 1 || r.PreviousSHA256 != "" || r.Index != -1 || r.Invocation == nil || len(r.Scope) == 0 || r.Image != nil || len(r.Manager) != 0 {
		return errors.New("APK prefix archive lacks its exact original initial intent")
	}
	var scope archivedScope
	scopeRaw := append(append([]byte(nil), r.Scope...), '\n')
	if err := canonical(scopeRaw, &scope); err != nil {
		return err
	}
	if Digest(scopeRaw) != intent.ScopeSHA256 || scope.Schema != "syswarden-apk-removal-preparation-scope/v1" || scope.Purpose != "absent-service-image-fence-and-exact-restoration" || scope.NativeResume || scope.PackageErase || scope.HookAcknowledgment || len(scope.Images) != 3 {
		return errors.New("APK prefix archive changed original scope")
	}
	if err := validateBindings(scope, *r.Invocation, first.Original, intent.ScopeSHA256); err != nil {
		return err
	}
	var images [3]image
	paths := []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"}
	for i, item := range scope.Images {
		id := item.Original.Identity
		if item.Path != paths[i] || item.FencedMode != 0100640 || id.Mode != 0100750 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Device == 0 || id.Inode == 0 || id.Size <= 0 || !hashPattern.MatchString(item.Original.SHA256) {
			return errors.New("APK prefix archive changed fixed original image scope")
		}
		images[i] = item.Original
	}
	previous := ""
	challenges := map[string]bool{}
	for i, raw := range receipts {
		var h archivedHead
		if err := canonical(append(append([]byte(nil), lines[i]...), '\n'), &h); err != nil {
			return err
		}
		sequence := uint64(i + 1)
		sum := Digest(raw)
		if h.Schema != "syswarden-apk-removal-preparation-head/v1" || h.Transaction != intent.Transaction || h.Sequence != sequence || h.PreviousSHA256 != previous || h.ReceiptSHA256 != sum {
			return errors.New("APK prefix archive head is detached or reordered")
		}
		challenge := ""
		if i <= 2*k {
			var old archivedReceipt
			if err := canonical(raw, &old); err != nil {
				return err
			}
			request := old.Request
			challenge = request.Challenge
			if old.Schema != "syswarden-apk-removal-preparation-receipt/v1" || old.Transaction != intent.Transaction || old.Sequence != sequence || old.PreviousSHA256 != previous || old.ScopeSHA256 != intent.ScopeSHA256 || old.Original != first.Original || old.TerminalRestoration || old.NativeResume || old.PackageErase || old.HookAcknowledgment || request.Schema != "syswarden-apk-removal-preparation-request/v1" || request.Sequence != sequence || request.PreviousSHA256 != previous || len(request.Manager) != 0 {
				return errors.New("APK prefix archive original fenced receipt differs")
			}
			if i > 0 {
				index := (i - 1) / 2
				operation := "fence-intent"
				if i%2 == 0 {
					operation = "fenced"
				}
				if request.Operation != operation || request.Index != index || request.Image == nil || request.Invocation != nil || len(request.Scope) != 0 {
					return errors.New("APK prefix archive is not a settled contiguous fenced prefix")
				}
				actual := *request.Image
				if operation == "fence-intent" {
					if actual != images[index] {
						return errors.New("APK prefix original fence intent changed")
					}
				} else {
					if !prefixModeOnly(images[index], actual, scope.Images[index].FencedMode) {
						return errors.New("APK prefix original fence changed other image state")
					}
					images[index] = actual
				}
			}
		} else {
			var receipt archivedPrefixReceipt
			if err := canonical(raw, &receipt); err != nil {
				return err
			}
			request := receipt.Request
			challenge = request.Challenge
			terminal := i == len(receipts)-1
			if receipt.Schema != "syswarden-apk-preparation-prefix-receipt/v1" || receipt.Transaction != intent.Transaction || receipt.Sequence != sequence || receipt.PreviousSHA256 != previous || receipt.ScopeSHA256 != intent.ScopeSHA256 || receipt.Original != first.Original || receipt.TerminalRestoration != terminal || receipt.NativeResume || receipt.PackageErase || receipt.HookAcknowledgment || request.Schema != "syswarden-apk-preparation-prefix-request/v1" || request.Sequence != sequence || request.PreviousSHA256 != previous || request.Count != k {
				return errors.New("APK prefix reconciliation receipt changed its exact original attempt")
			}
			offset := i - (1 + 2*k)
			if offset == 0 || terminal {
				operation := "prefix-begin"
				if terminal {
					operation = "prefix-terminal"
				}
				if request.Operation != operation || request.Index != -1 || request.Images != images {
					return errors.New("APK prefix reconciliation boundary changed physical images")
				}
			} else {
				index := k - 1 - (offset-1)/2
				operation := "prefix-restore-intent"
				if offset%2 == 0 {
					operation = "prefix-restored"
				}
				if request.Operation != operation || request.Index != index {
					return errors.New("APK prefix restoration is not exact reverse changed-prefix order")
				}
				for n, actual := range request.Images {
					if n != index || operation == "prefix-restore-intent" {
						if actual != images[n] {
							return errors.New("APK prefix restore changed an unauthorized image")
						}
					} else {
						if !prefixModeOnly(images[n], actual, scope.Images[n].Original.Identity.Mode) {
							return errors.New("APK prefix restored tuple exceeds exact original mode")
						}
						images[n] = actual
					}
				}
			}
		}
		if !hashPattern.MatchString(challenge) || challenges[challenge] {
			return errors.New("APK prefix archive repeats or omits an original challenge")
		}
		challenges[challenge] = true
		previous = sum
	}
	for i, current := range images {
		if i < k {
			if !prefixModeOnly(scope.Images[i].Original, current, scope.Images[i].Original.Identity.Mode) {
				return errors.New("APK prefix final restoration differs")
			}
		} else if current != scope.Images[i].Original {
			return errors.New("APK prefix untouched suffix changed")
		}
	}
	if previous != intent.TerminalReceiptSHA256 {
		return errors.New("APK prefix terminal differs from catalog intent")
	}
	return nil
}
func prefixModeOnly(before, after image, mode uint32) bool {
	if after.Identity.Mode != mode {
		return false
	}
	after.Identity.Mode = before.Identity.Mode
	after.Identity.ChangedSec = before.Identity.ChangedSec
	after.Identity.ChangedNS = before.Identity.ChangedNS
	return after == before
}
