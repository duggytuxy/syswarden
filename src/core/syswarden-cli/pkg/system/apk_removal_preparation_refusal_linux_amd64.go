//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"syscall"
)

const apkRemovalPreparationRefusalSchema = "syswarden-apk-removal-preparation-refusal/v1"

// Refusal carries closed diagnostic codes and the original request binding.
// It cannot carry a scope, an approval or a successful result.
type apkRemovalPreparationRefusal struct {
	Schema       string           `json:"schema"`
	Operation    string           `json:"operation"`
	Challenge    string           `json:"challenge"`
	IntentSHA256 string           `json:"intent_sha256"`
	Outside      apkNativeProcess `json:"outside"`
	Keeper       apkNativeProcess `json:"keeper"`
	Stage        string           `json:"stage"`
	Class        string           `json:"class"`
}

type apkRemovalPreparationStageError struct {
	stage string
	cause error
}

func (e *apkRemovalPreparationStageError) Error() string { return e.cause.Error() }
func (e *apkRemovalPreparationStageError) Unwrap() error { return e.cause }
func apkRemovalPreparationStageFailure(stage string, cause error) error {
	if cause == nil {
		return nil
	}
	return &apkRemovalPreparationStageError{stage: stage, cause: cause}
}

// Check errors retain the actual causal error locally. Only a closed fallback
// code is eligible for the refusal diagnostic if no fixed leaf class matches.
type apkRemovalPreparationCheckError struct {
	class string
	cause error
}

func (e *apkRemovalPreparationCheckError) Error() string { return e.cause.Error() }
func (e *apkRemovalPreparationCheckError) Unwrap() error { return e.cause }
func apkRemovalPreparationCheckFailure(class string, cause error) error {
	if cause == nil {
		return nil
	}
	return &apkRemovalPreparationCheckError{class: class, cause: cause}
}
func validAPKRemovalPreparationCheck(class string) bool {
	switch class {
	case "intent-outside-peer", "intent-source-validation", "intent-record", "intent-boot-clock", "intent-source-custody", "intent-stopped-native", "intent-publication", "intent-cron-writer", "intent-activation-absence", "source-manifest", "source-archive-before", "source-inventory", "source-installed-root", "source-package-header", "source-executable", "source-native-executable", "source-startup", "stopped-launch-peer", "stopped-offer", "stopped-native-before", "stopped-native-after", "stopped-held-ofd", "stopped-original-snapshot":
		return true
	}
	return false
}

func validAPKRemovalPreparationStage(stage string) bool {
	if validAPKRemovalFirstHookStage(stage) {
		return true
	}
	switch stage {
	case "operation", "consumer-owner", "intent", "images", "image-bindings", "consumer-scan", "services", "scope":
		return true
	case "terminal-request", "terminal-ack", "terminal-post-ack", "retirement-preflight", "retirement-request", "retirement-response", "retirement-response-readback", "retirement-post-ack":
		return true
	}
	return false
}

// Keys are fixed source errors. Unknown errors and operational values are
// intentionally not serialized, quoted or hashed.
var apkRemovalPreparationRefusalClasses = map[string]string{
	"APK stopped native observation lacks its original claimed keeper launch":    "stopped-task-01",
	"APK stopped native pidfd target differs":                                    "stopped-task-02",
	"APK stopped native original process has exited":                             "stopped-task-03",
	"APK stopped native tracer is not an original supervisor thread":             "stopped-task-04",
	"APK stopped native argv differs from its exact prospective profile":         "stopped-task-05",
	"APK stopped native has unexpected threads":                                  "stopped-task-06",
	"APK stopped native executable name changed":                                 "stopped-task-07",
	"APK stopped native task changed during observation":                         "stopped-task-08",
	"APK stopped native argv changed during observation":                         "stopped-task-09",
	"APK stopped native stat is malformed":                                       "stopped-task-10",
	"APK native is not in its original ptrace stop":                              "stopped-task-11",
	"APK stopped native ancestry is not canonical":                               "stopped-task-12",
	"APK stopped native generation or parent differs":                            "stopped-task-13",
	"APK stopped native status is malformed":                                     "stopped-task-14",
	"APK stopped native status is repeated or malformed":                         "stopped-task-15",
	"APK stopped native status is not canonical":                                 "stopped-task-16",
	"APK stopped native original tracer or inherited containment differs":        "stopped-task-17",
	"APK stopped native proc request exceeds its fixed source bounds":            "stopped-task-18",
	"APK stopped native proc input is not a kernel regular leaf":                 "stopped-task-19",
	"APK stopped native proc input exceeds its bound":                            "stopped-task-20",
	"APK stopped native proc leaf changed during reading":                        "stopped-task-21",
	"APK keeper lacks its actual original supervisor launch owner":               "keeper-launch-01",
	"APK keeper launch lost its original child-creating thread":                  "keeper-launch-02",
	"APK keeper original supervisor launch has completed":                        "keeper-launch-03",
	"APK keeper original launch ancestry or source differs":                      "keeper-launch-04",
	"APK keeper launch lost its original concrete signed source":                 "keeper-launch-05",
	"APK keeper original process changed":                                        "keeper-launch-06",
	"APK keeper launch runtime custody differs":                                  "keeper-launch-07",
	"APK keeper launch native image is not its retained runtime":                 "keeper-launch-08",
	"APK keeper launch original boot changed":                                    "keeper-launch-09",
	"APK keeper launch ownership is absent":                                      "keeper-launch-10",
	"APK keeper stopped-lock attempt is one-shot":                                "keeper-launch-11",
	"APK original snapshot requires original keeper and consumer custody":        "original-snapshot-01",
	"APK original snapshot requires a finite deadline":                           "original-snapshot-02",
	"APK original snapshot claim is one-shot and original-owner only":            "original-snapshot-03",
	"APK original snapshot selection differs from its retained signed launch":    "original-snapshot-04",
	"APK original registration differs from the retained signed archive":         "original-snapshot-05",
	"APK original snapshot has no retained sealed bytes":                         "original-snapshot-06",
	"APK original native state changed while held by its original keeper":        "original-snapshot-07",
	"APK original snapshot lost its same-keeper source and consumer binding":     "original-snapshot-08",
	"APK original snapshot closure lacks original reaping custody":               "original-snapshot-09",
	"APK outside lock custody requires the original supervisor and native child": "process-handle-01",
	"APK original process handle is absent or closed":                            "process-handle-02",
	"APK original process binding is incomplete":                                 "process-handle-03",
	"APK original process binding requires kernel procfs":                        "process-handle-04",
	"APK original process handle target differs":                                 "process-handle-05",
	"APK original process handle is no longer live":                              "process-handle-06",
	"APK original process generation or executable differs":                      "process-handle-07",
	"APK process handle record is malformed":                                     "process-handle-08",
	"APK process handle target is malformed":                                     "process-handle-09",
	"APK process handle target is not an original live PID":                      "process-handle-10",
	"APK process handle lacks one original live target":                          "process-handle-11",

	"removal publication custody is not its original live owner":                                   "publication-owner",
	"retained removal configuration directory changed":                                             "publication-retained-directory",
	"named removal configuration directory changed":                                                "publication-named-directory",
	"activation directory metadata is unsafe":                                                      "activation-directory-metadata",
	"activation directory ownership is unavailable or foreign":                                     "activation-directory-owner",
	"activation path must be canonical and absolute":                                               "activation-directory-path",
	"activation ancestor is not protected":                                                         "activation-ancestor-protection",
	"activation ancestor changed while opening":                                                    "activation-ancestor-changed",
	"private scheduling lease is unavailable":                                                      "cron-owner",
	"private scheduling lock changed during ownership":                                             "cron-named-lock",
	"held scheduling lock identity or metadata changed":                                            "cron-held-lock",
	"cron path lacks Unix identity metadata":                                                       "cron-unix-metadata",
	"cron directory path changed before mutation":                                                  "cron-directory-changed",
	"activation absence lost its original publication borrow":                                      "absence-borrow",
	"activation absence custody is unavailable":                                                    "absence-owner",
	"activation absence ancestor changed after capture":                                            "absence-ancestor",
	"activation absence path is not canonical":                                                     "absence-path",
	"activation state already exists; inactive authority cannot be inferred":                       "absence-state-exists",
	"activation state retirement is incomplete; preserve its intent and finish authorized removal": "absence-retirement",
	"activation policy capture requires a context":                                                 "policy-context",
	"activation policy capture is unavailable":                                                     "policy-capture",
	"activation policy schema has an unsupported environment namespace":                            "policy-environment-schema",
	"activation policy requires TOML-only configuration; remove modular configuration environment overrides before capture or use": "policy-environment",
	"configuration edit publication requires explicit recovery; preserve its intent and private file pair":                         "policy-pending-edit",
	"merged configuration snapshot is missing":                                            "policy-snapshot",
	"configuration root changed during user-module transaction":                           "policy-config-root",
	"modules root changed during user-module transaction":                                 "policy-module-root",
	"TOML module inventory changed during user-module transaction":                        "policy-module-inventory",
	"configuration directory exceeds the edit/preview inventory limit":                    "policy-inventory-bound",
	"APK guarded launch lost original signed-source ownership":                            "source-owner",
	"APK guarded launch lost its original retained archive descriptor":                    "source-archive-owner",
	"APK guarded source belongs to another original process":                              "source-process",
	"APK guarded signed code source differs from its original provenance":                 "source-provenance",
	"APK guarded signed package artifact changed":                                         "source-artifact",
	"APK executing launch source differs from the signed archive member":                  "source-cli-member",
	"APK signed archive lacks exactly one original CLI source member":                     "source-cli-count",
	"APK signed launch archive changed during source verification":                        "source-archive-after",
	"APK guarded source cannot exclude the fixed installed CLI inode":                     "source-installed-inode",
	"APK guarded roles must execute the retained external signed source":                  "source-installed-image",
	"APK guarded launch runtime source changed":                                           "source-runtime",
	"APK guarded launch original boot changed":                                            "source-boot",
	"APK stopped-lock offer lacks its original keeper owner":                              "stopped-offer-owner",
	"APK stopped-lock offer differs from its original launch and bounded descriptor role": "stopped-offer-binding",
	"APK stopped-lock offer is not from this original boot":                               "stopped-offer-boot",
	"APK stopped-lock partial custody is unavailable or refused":                          "stopped-owner",
	"APK stopped-lock receipt lost the original native descriptor":                        "stopped-native-descriptor",
	"APK stopped-lock owner is absent":                                                    "stopped-owner-absent",

	"APK preparation original invocation deadline expired":                                    "invocation-deadline",
	"APK preparation boot clock is invalid":                                                   "invocation-boot-clock",
	"APK preparation lacks its exact original invocation binding":                             "invocation-record",
	"APK removal process start identity is invalid":                                           "process-start",
	"APK removal process stat is incomplete":                                                  "process-stat",
	"APK removal process stat lacks its exact PID":                                            "process-pid",
	"APK removal process inventory changed during exclusion observation":                      "process-inventory-changed",
	"APK preparation intent is not its original live owner":                                   "intent-owner",
	"APK preparation intent differs from its original signed source":                          "intent-source",
	"APK preparation requires the same actual source, stopped native and consumer generation": "intent-generation",
	"APK preparation lost its original outside-to-keeper bootstrap":                           "intent-bootstrap",
	"APK preparation service inventory is not canonical and unique":                           "service-inventory",
	"APK preparation directory lacks its original proof key":                                  "directory-proof-key",
	"APK preparation service input lacks exact bytes":                                         "service-bytes",
	"APK preparation service absence or membership mixes physical identity":                   "service-proof-kind",
	"APK preparation service input kind differs from its physical mode":                       "service-mode",
	"APK preparation service input lacks protected original metadata":                         "service-metadata",
	"APK preparation service inventory kind is unsupported":                                   "service-kind",
	"APK preparation requires the exact absent service pair and manager names":                "service-not-absent",
	"APK preparation lacks original manager namespace membership":                             "manager-membership",
	"APK preparation service absence inventory is incomplete":                                 "service-incomplete",
	"APK preparation service inputs changed during assessment":                                "service-changed",
	"APK preparation requires both original service observations":                             "service-pair",
	"APK preparation supports only the exact absent service pair":                             "service-pair-not-absent",
	"APK preparation service endpoint changed while binding bytes":                            "service-endpoint-changed",
	"unsafe OpenRC observation directory":                                                     "openrc-directory",
	"OpenRC directory changed while opening":                                                  "openrc-directory-changed",
	"OpenRC inventory is unreadable or exceeds its limit":                                     "openrc-inventory",
	"OpenRC contains pending or unsupported service state":                                    "openrc-pending",
	"unsafe or oversized OpenRC observation file":                                             "openrc-file",
	"OpenRC file changed during observation":                                                  "openrc-file-changed",
	"OpenRC observation exceeds its total byte limit":                                         "openrc-byte-limit",
	"unsafe OpenRC service link":                                                              "openrc-link",
	"OpenRC service link changed or has an unsupported target":                                "openrc-link-target",
	"unsafe OpenRC observation root":                                                          "openrc-root",
	"OpenRC is not in a stable supported runlevel":                                            "openrc-runlevel",
	"OpenRC runlevel aliases require administrator review":                                    "openrc-runlevel-alias",
	"OpenRC retains state for a missing service definition":                                   "openrc-missing-definition-state",
	"APK preparation scope lacks its exact bounded effect set":                                "scope-bindings",
	"APK preparation image scope differs from the fixed signed modes":                         "scope-image",
	"APK preparation scope lacks its original native bytes":                                   "scope-native-bytes",
	"APK temporary fencing differs from the explicitly reviewed effect scope":                 "scope-approval-mismatch",
}

func apkRemovalPreparationRefusalClass(err error) string {
	var remote *apkRemovalFirstHookRefusalError
	if errors.As(err, &remote) && validAPKRemovalFirstHookStage(remote.refusal.Stage) && validAPKRemovalPreparationClass(remote.refusal.Class) {
		return remote.refusal.Class
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, os.ErrPermission):
		return "permission"
	case errors.Is(err, os.ErrNotExist):
		return "not-found"
	case errors.Is(err, syscall.EIO):
		return "io"
	case errors.Is(err, syscall.EBUSY), errors.Is(err, syscall.EWOULDBLOCK):
		return "busy"
	}
	fallback := "unclassified"
	queue := []error{err}
	for n := 0; n < 32 && len(queue) > 0; n++ {
		current := queue[0]
		queue = queue[1:]
		if current == nil {
			continue
		}
		if class, ok := apkRemovalPreparationRefusalClasses[current.Error()]; ok {
			return class
		}
		if class, ok := apkRemovalFirstHookRefusalClasses[current.Error()]; ok {
			return class
		}
		if check, ok := current.(*apkRemovalPreparationCheckError); ok && validAPKRemovalPreparationCheck(check.class) {
			fallback = check.class
		}
		if joined, ok := current.(interface{ Unwrap() []error }); ok {
			parts := joined.Unwrap()
			if len(parts) <= 32-len(queue) {
				queue = append(queue, parts...)
			}
		} else if next := errors.Unwrap(current); next != nil {
			queue = append(queue, next)
		}
	}
	return fallback
}
func validAPKRemovalPreparationClass(class string) bool {
	for _, allowed := range apkRemovalFirstHookRefusalClasses {
		if class == allowed {
			return true
		}
	}
	if validAPKRemovalPreparationCheck(class) {
		return true
	}
	switch class {
	case "canceled", "deadline", "permission", "not-found", "io", "busy", "unclassified":
		return true
	}
	for _, allowed := range apkRemovalPreparationRefusalClasses {
		if class == allowed {
			return true
		}
	}
	return false
}
func newAPKRemovalPreparationRefusal(request apkRemovalPreparationExchange, cause error) apkRemovalPreparationRefusal {
	stage := "operation"
	var remote *apkRemovalFirstHookRefusalError
	if errors.As(cause, &remote) && validAPKRemovalFirstHookStage(remote.refusal.Stage) && validAPKRemovalPreparationClass(remote.refusal.Class) {
		return apkRemovalPreparationRefusal{apkRemovalPreparationRefusalSchema, "refused", request.Challenge, request.IntentSHA256, request.Outside, request.Keeper, remote.refusal.Stage, remote.refusal.Class}
	}
	var original *apkRemovalPreparationStageError
	if errors.As(cause, &original) && validAPKRemovalPreparationStage(original.stage) {
		stage = original.stage
	}
	return apkRemovalPreparationRefusal{apkRemovalPreparationRefusalSchema, "refused", request.Challenge, request.IntentSHA256, request.Outside, request.Keeper, stage, apkRemovalPreparationRefusalClass(cause)}
}
func validateAPKRemovalPreparationRefusal(refusal apkRemovalPreparationRefusal, request apkRemovalPreparationExchange, raw []byte) error {
	canonical, err := apkExecutionJSON(refusal)
	if err != nil || !bytes.Equal(canonical, raw) || len(raw) > 16<<10 ||
		refusal.Schema != apkRemovalPreparationRefusalSchema || refusal.Operation != "refused" ||
		refusal.Challenge != request.Challenge || refusal.IntentSHA256 != request.IntentSHA256 ||
		refusal.Outside != request.Outside || refusal.Keeper != request.Keeper ||
		!validAPKRemovalPreparationStage(refusal.Stage) || !validAPKRemovalPreparationClass(refusal.Class) {
		return errors.New("APK preparation refusal differs from its original authenticated request")
	}
	return nil
}
