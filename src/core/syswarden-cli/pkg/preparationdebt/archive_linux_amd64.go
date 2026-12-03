//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"encoding/json"
	"errors"
)

// These private projections validate an archive's exact data chain. They do
// not reconstruct the supervisor, invocation, image lease or stopped task.
type image struct {
	Identity Identity `json:"identity"`
	SHA256   string   `json:"sha256"`
}
type scopedImage struct {
	Path       string `json:"path"`
	Original   image  `json:"original"`
	FencedMode uint32 `json:"fenced_mode"`
}
type archivedScope struct {
	Schema             string            `json:"schema"`
	Purpose            string            `json:"purpose"`
	BootID             string            `json:"boot_id"`
	Selected           archivedSelected  `json:"selected"`
	SourceVersion      string            `json:"source_version"`
	ManifestSHA256     string            `json:"manifest_sha256"`
	SignatureSHA256    string            `json:"signature_sha256"`
	ArchiveSHA256      string            `json:"archive_sha256"`
	Images             []scopedImage     `json:"images"`
	Runtime            []archivedRuntime `json:"runtime"`
	World              archivedPayload   `json:"world"`
	Database           archivedPayload   `json:"database"`
	ActivationAbsence  string            `json:"activation_absence_sha256"`
	Services           archivedServices  `json:"services"`
	NativeResume       bool              `json:"native_resume"`
	PackageErase       bool              `json:"package_erase"`
	HookAcknowledgment bool              `json:"hook_acknowledgment"`
}
type archivedRequest struct {
	Schema         string              `json:"schema"`
	Operation      string              `json:"operation"`
	Challenge      string              `json:"challenge"`
	Sequence       uint64              `json:"sequence"`
	PreviousSHA256 string              `json:"previous_sha256"`
	Index          int                 `json:"index"`
	Invocation     *archivedInvocation `json:"invocation,omitempty"`
	Scope          json.RawMessage     `json:"scope,omitempty"`
	Image          *image              `json:"image,omitempty"`
	Manager        json.RawMessage     `json:"manager,omitempty"`
}
type archivedReceipt struct {
	Schema              string           `json:"schema"`
	Transaction         string           `json:"transaction"`
	Sequence            uint64           `json:"sequence"`
	PreviousSHA256      string           `json:"previous_sha256"`
	ScopeSHA256         string           `json:"scope_sha256"`
	Original            archivedOriginal `json:"original_snapshot"`
	Request             archivedRequest  `json:"request"`
	TerminalRestoration bool             `json:"terminal_restoration"`
	NativeResume        bool             `json:"native_resume"`
	PackageErase        bool             `json:"package_erase"`
	HookAcknowledgment  bool             `json:"hook_acknowledgment"`
}
type archivedHead struct {
	Schema         string `json:"schema"`
	Transaction    string `json:"transaction"`
	Sequence       uint64 `json:"sequence"`
	PreviousSHA256 string `json:"previous_sha256"`
	ReceiptSHA256  string `json:"receipt_sha256"`
}

func validateArchiveChain(intent Intent, head []byte, receipts [][]byte) error {
	if _, ok := firstHookProfile(intent.Schema); ok {
		return validateFirstHookArchiveChain(intent, head, receipts)
	}
	if intent.Schema == PrefixIntentSchema {
		return validatePrefixArchiveChain(intent, head, receipts)
	}
	if intent.PrefixCount != 0 {
		return errors.New("APK non-prefix archive contains a prefix assertion")
	}
	if intent.Schema == NoEffectIntentSchema {
		return validateNoEffectArchiveChain(intent, head, receipts)
	}
	if len(head) == 0 || head[len(head)-1] != '\n' || len(receipts) != 14 {
		return errors.New("APK retired absent-image chain is incomplete")
	}
	lines := bytes.Split(head[:len(head)-1], []byte{'\n'})
	if len(lines) != len(receipts) {
		return errors.New("APK archived head count differs from its immutable receipts")
	}
	operations := []string{"intent", "fence-intent", "fenced", "fence-intent", "fenced", "fence-intent", "fenced", "restore-intent", "restored", "restore-intent", "restored", "restore-intent", "restored", "terminal"}
	indices := []int{-1, 0, 0, 1, 1, 2, 2, 2, 2, 1, 1, 0, 0, -1}
	previous := ""
	challenges := map[string]bool{}
	var original archivedOriginal
	var scope archivedScope
	var images [3]image
	for i, raw := range receipts {
		var h archivedHead
		var receipt archivedReceipt
		if err := errors.Join(canonical(append(append([]byte(nil), lines[i]...), '\n'), &h), canonical(raw, &receipt)); err != nil {
			return err
		}
		sequence := uint64(i + 1)
		sum := Digest(raw)
		if h.Schema != "syswarden-apk-removal-preparation-head/v1" || h.Transaction != intent.Transaction || h.Sequence != sequence || h.PreviousSHA256 != previous || h.ReceiptSHA256 != sum {
			return errors.New("APK retired preparation head was detached, truncated or replayed")
		}
		request := receipt.Request
		if receipt.Schema != "syswarden-apk-removal-preparation-receipt/v1" || receipt.Transaction != intent.Transaction || receipt.Sequence != sequence || receipt.PreviousSHA256 != previous || receipt.ScopeSHA256 != intent.ScopeSHA256 || receipt.TerminalRestoration != (i == 13) || receipt.NativeResume || receipt.PackageErase || receipt.HookAcknowledgment {
			return errors.New("APK retired preparation receipt exceeds the exact restoration scope")
		}
		if request.Schema != "syswarden-apk-removal-preparation-request/v1" || request.Sequence != sequence || request.PreviousSHA256 != previous || request.Operation != operations[i] || request.Index != indices[i] || !hashPattern.MatchString(request.Challenge) || challenges[request.Challenge] || len(request.Manager) != 0 {
			return errors.New("APK retired preparation operation is duplicated, reordered or includes manager effects")
		}
		challenges[request.Challenge] = true
		if i == 0 {
			if request.Invocation == nil || len(request.Scope) == 0 || request.Image != nil {
				return errors.New("APK retired preparation lacks its original complete intent")
			}
			original = receipt.Original
			if err := canonical(append(append([]byte(nil), request.Scope...), '\n'), &scope); err != nil {
				return err
			}
			if Digest(append(append([]byte(nil), request.Scope...), '\n')) != intent.ScopeSHA256 || scope.Schema != "syswarden-apk-removal-preparation-scope/v1" || scope.Purpose != "absent-service-image-fence-and-exact-restoration" || scope.NativeResume || scope.PackageErase || scope.HookAcknowledgment || len(scope.Images) != 3 {
				return errors.New("APK retirement cannot reinterpret another preparation profile")
			}
			if err := validateBindings(scope, *request.Invocation, receipt.Original, intent.ScopeSHA256); err != nil {
				return err
			}
			paths := []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"}
			for n, item := range scope.Images {
				id := item.Original.Identity
				if item.Path != paths[n] || item.FencedMode != 0100640 || id.Mode != 0100750 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Device == 0 || id.Inode == 0 || id.Size <= 0 || !hashPattern.MatchString(item.Original.SHA256) {
					return errors.New("APK retired image intent differs from the fixed original image profile")
				}
				images[n] = item.Original
			}
		} else {
			if request.Invocation != nil || len(request.Scope) != 0 || receipt.Original != original {
				return errors.New("APK retired progress replaced its original invocation or snapshot")
			}
			if i == 13 {
				if request.Image != nil {
					return errors.New("APK retirement terminal repeats an image effect")
				}
			} else {
				if request.Image == nil {
					return errors.New("APK retirement image observation is missing")
				}
				index := request.Index
				actual := *request.Image
				if request.Operation == "fence-intent" || request.Operation == "restore-intent" {
					if actual != images[index] {
						return errors.New("APK retired effect intent differs from the preceding physical image")
					}
				} else {
					mode := scope.Images[index].FencedMode
					if request.Operation == "restored" {
						mode = scope.Images[index].Original.Identity.Mode
					}
					compared := actual
					compared.Identity.Mode = images[index].Identity.Mode
					compared.Identity.ChangedSec = images[index].Identity.ChangedSec
					compared.Identity.ChangedNS = images[index].Identity.ChangedNS
					if actual.Identity.Mode != mode || compared != images[index] {
						return errors.New("APK retired effect changed more than the exact original mode and change time")
					}
					images[index] = actual
				}
			}
		}
		previous = sum
	}
	if previous != intent.TerminalReceiptSHA256 {
		return errors.New("APK retirement terminal receipt differs from the catalog intent")
	}
	return nil
}
