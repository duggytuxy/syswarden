//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"reflect"
)

// These closed codes report refusal only. They carry no helper descriptor,
// held observation, hook acknowledgment or new permission to advance.
type apkRemovalFirstHookRefusal struct {
	Stage string `json:"stage"`
	Class string `json:"class"`
}

type apkRemovalFirstHookRefusalError struct{ refusal apkRemovalFirstHookRefusal }

func (e *apkRemovalFirstHookRefusalError) Error() string {
	return "APK first-hook refused at " + e.refusal.Stage + " (" + e.refusal.Class + ")"
}

func validAPKRemovalFirstHookStage(stage string) bool {
	switch stage {
	case "first-hook-preflight", "first-hook-attach", "first-hook-advance", "first-hook-await-prompt", "first-hook-confirm", "first-hook-accept", "first-hook-observe", "first-hook-phase", "first-hook-send":
		return true
	}
	return false
}

// Exact source literals only. Unknown messages and operational values remain
// local and map to the existing unclassified code, never raw message payloads.
var apkRemovalFirstHookRefusalClasses = map[string]string{
	"APK confirmation wait requires its original launched input owner":                "first-hook-prompt-owner",
	"APK family ended before its exact confirmation prompt":                           "first-hook-prompt-family-ended",
	"APK confirmation output exceeds its fixed readiness bound":                       "first-hook-prompt-size",
	"APK confirmation input observation lost original custody":                        "first-hook-prompt-custody",
	"APK confirmation pipe inode changed":                                             "first-hook-prompt-pipe-identity",
	"APK confirmation pipe endpoint direction changed":                                "first-hook-prompt-pipe-flags",
	"APK confirmation original supervisor changed":                                    "first-hook-prompt-supervisor",
	"APK confirmation native executable differs from admitted startup":                "first-hook-prompt-native",
	"APK native stdin differs from the retained blocking self-writer pipe":            "first-hook-prompt-stdin",
	"APK removal summary is incomplete or outside the admitted single-removal format": "first-hook-prompt-summary",
	"APK pre-confirmation native role differs from the original traced root":          "first-hook-prompt-trace-root",
	"APK pre-confirmation native lost original inherited containment":                 "first-hook-prompt-containment",
	"APK pre-confirmation native has unexpected threads or descendants":               "first-hook-prompt-descendants",
	"APK pre-confirmation native lacks its original traced birth":                     "first-hook-prompt-birth",
	"APK guarded output original native process changed":                              "first-hook-output-native",
	"APK guarded output is not the exact stopped-native argument profile":             "first-hook-output-argv",
	"APK guarded output is empty or exceeds its fixed byte bound":                     "first-hook-output-size",
	"APK guarded stdout or stderr lost its original append-only inode":                "first-hook-output-descriptor",
	"APK guarded output changed during its bounded read":                              "first-hook-output-read",
	"APK guarded output descriptor changed during observation":                        "first-hook-output-drift",
	"APK guarded output retained identity changed during observation":                 "first-hook-output-identity",
	"APK first-hook exact prompt changed before confirmation":                         "first-hook-confirmation-changed",
	"APK first-hook confirmation no longer owns the original pre-prompt phase":        "first-hook-confirmation-phase",
	"APK first-hook exact confirmation was incomplete and cannot be retried":          "first-hook-confirmation-write",
	"APK first-hook original process exited before controlled family abort":           "first-hook-premature-exit",
	"APK first-hook exec arguments differ from the exact original interpreter entry":  "first-hook-helper-argv",
	"APK first-hook exec differs from original signed helper image":                   "first-hook-helper-image",
	"APK first-hook refuses an unexpected child before resume":                        "first-hook-helper-birth",
}

func newAPKRemovalFirstHookRefusal(request apkRemovalFirstHookExchange, cause error) apkRemovalFirstHookExchange {
	stage := "first-hook-preflight"
	var boundary *apkRemovalPreparationStageError
	if errors.As(cause, &boundary) && validAPKRemovalFirstHookStage(boundary.stage) {
		stage = boundary.stage
	}
	return apkRemovalFirstHookExchange{Schema: apkRemovalFirstHookExchangeSchema, Operation: "refused", Binding: request.Binding, Refusal: &apkRemovalFirstHookRefusal{stage, apkRemovalPreparationRefusalClass(cause)}}
}

// Equality validates response data against the original request. The caller
// separately authenticates the original live peer and exact SCM descriptor count.
func validateAPKRemovalFirstHookRefusal(packet, request apkRemovalFirstHookExchange, raw []byte, descriptorCount int) error {
	canonical, err := apkExecutionJSON(packet)
	if err != nil || !bytes.Equal(canonical, raw) || len(raw) > apkRemovalDispatchPacketLimit || descriptorCount != 0 || request.Schema != apkRemovalFirstHookExchangeSchema || request.Operation != "advance" || request.Held != nil || request.Refusal != nil || packet.Schema != request.Schema || packet.Operation != "refused" || packet.Held != nil || packet.Refusal == nil || !reflect.DeepEqual(packet.Binding, request.Binding) || !validAPKRemovalFirstHookStage(packet.Refusal.Stage) || !validAPKRemovalPreparationClass(packet.Refusal.Class) {
		return errors.New("APK first-hook refusal differs from its original authenticated exchange")
	}
	return nil
}

// Keep the same original supervisor alive through receipt validation. Only the
// already-supported abort may follow; no retry, held response or hook ACK exists.
func (b *apkRemovalGuardedSupervisorBootstrap) refuseFirstHook(ctx context.Context, request apkRemovalFirstHookExchange, cause error) (bool, error) {
	if b == nil || b.owner != b || cause == nil || b.firstHook != nil && b.firstHook.responseAttempted {
		return false, cause
	}
	response := newAPKRemovalFirstHookRefusal(request, cause)
	raw, err := apkExecutionJSON(response)
	if err != nil {
		return false, errors.Join(cause, err)
	}
	if err := sendAPKRemovalDispatchPacket(ctx, b.socket, raw, nil); err != nil {
		return false, errors.Join(cause, err)
	}
	operation, err := receiveAPKRemovalGuardedControl(ctx, b.socket, b.keeperHandle, b.keeper, b.supervisor, b.packet.Challenge)
	if err != nil || operation != "abort" {
		return false, errors.Join(cause, errors.New("APK first-hook refusal permits only original abort"), err)
	}
	return true, cause
}
