//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// These are parser data, not live peer or invocation owners. Successful
// comparison supplies no process capability or permission to perform work.
func refusalRequestFixture() apkRemovalPreparationExchange {
	return apkRemovalPreparationExchange{Schema: apkRemovalPreparationExchangeSchema, Operation: "prepare", Challenge: strings.Repeat("1", 64), IntentSHA256: strings.Repeat("2", 64), Outside: apkNativeProcess{PID: 10, ParentPID: 9, Start: 100}, Keeper: apkNativeProcess{PID: 11, ParentPID: 10, Start: 101}}
}

func TestAPKPreparationRefusalPreservesCauseAndClosedCodes(t *testing.T) {
	request := refusalRequestFixture()
	cause := errors.New("APK removal process start identity is invalid")
	wrapped := apkRemovalPreparationStageFailure("consumer-scan", cause)
	if !errors.Is(wrapped, cause) || wrapped.Error() != cause.Error() {
		t.Fatal("diagnostic changed original causal refusal")
	}
	for _, causal := range []error{fmt.Errorf("process %d: %w", 303, cause), errors.Join(errors.New("unknown private detail"), fmt.Errorf("process %d: %w", 303, cause))} {
		if got := apkRemovalPreparationRefusalClass(causal); got != "process-start" {
			t.Fatal("wrapped original scanner cause lost", got)
		}
	}
	refusal := newAPKRemovalPreparationRefusal(request, wrapped)
	if refusal.Stage != "consumer-scan" || refusal.Class != "process-start" {
		t.Fatal("closed diagnostic code differs", refusal)
	}
	raw, err := apkExecutionJSON(refusal)
	if err != nil || validateAPKRemovalPreparationRefusal(refusal, request, raw) != nil {
		t.Fatal("exact data binding rejected", err)
	}
	var decoded apkRemovalPreparationRefusal
	if err := decodeAPKTransitionJSON(raw, &decoded); err != nil || decoded != refusal {
		t.Fatal("canonical refusal did not round-trip", err)
	}
	if got := newAPKRemovalPreparationRefusal(request, apkRemovalPreparationStageFailure("services", context.DeadlineExceeded)); got.Stage != "services" || got.Class != "deadline" {
		t.Fatal("deadline class changed")
	}
}

func TestAPKPreparationRefusalDoesNotSerializeOperationalValues(t *testing.T) {
	secret := "administrator-private-value\n\x1b[31m"
	refusal := newAPKRemovalPreparationRefusal(refusalRequestFixture(), apkRemovalPreparationStageFailure(secret, errors.New(secret)))
	raw, err := apkExecutionJSON(refusal)
	if err != nil || refusal.Stage != "operation" || refusal.Class != "unclassified" || bytes.Contains(raw, []byte("administrator-private-value")) {
		t.Fatal("unknown operational data escaped closed diagnostic codes", err)
	}
	for message, class := range apkRemovalPreparationRefusalClasses {
		if !validAPKRemovalPreparationClass(class) || apkRemovalPreparationRefusalClass(errors.New(message)) != class {
			t.Fatal("fixed source class is not stable", class)
		}
	}
}

func TestAPKPreparationRefusalRejectsReplayAndOutcomeSubstitution(t *testing.T) {
	request := refusalRequestFixture()
	original := newAPKRemovalPreparationRefusal(request, errors.New("unclassified private failure"))
	for _, change := range []func(*apkRemovalPreparationRefusal){
		func(r *apkRemovalPreparationRefusal) { r.Schema = apkRemovalPreparationExchangeSchema },
		func(r *apkRemovalPreparationRefusal) { r.Operation = "assessed" },
		func(r *apkRemovalPreparationRefusal) { r.Challenge = strings.Repeat("3", 64) },
		func(r *apkRemovalPreparationRefusal) { r.IntentSHA256 = strings.Repeat("4", 64) },
		func(r *apkRemovalPreparationRefusal) { r.Outside.Start++ },
		func(r *apkRemovalPreparationRefusal) { r.Keeper.PID++ },
		func(r *apkRemovalPreparationRefusal) { r.Stage = "approved" },
		func(r *apkRemovalPreparationRefusal) { r.Class = "private operational details" },
		func(r *apkRemovalPreparationRefusal) { r.Class = strings.Repeat("x", 16<<10) },
	} {
		r := original
		change(&r)
		raw, err := apkExecutionJSON(r)
		if err == nil && validateAPKRemovalPreparationRefusal(r, request, raw) == nil {
			t.Fatal("altered refusal was accepted")
		}
	}
	raw, err := apkExecutionJSON(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{append([]byte(" "), raw...), append(append([]byte(nil), raw...), raw...), bytes.Replace(raw, []byte(`"stage":`), []byte(`"scope":{},"stage":`), 1), bytes.Replace(raw, []byte(`"stage":`), []byte(`"stage":"operation","stage":`), 1)} {
		var decoded apkRemovalPreparationRefusal
		if err := decodeAPKTransitionJSON(invalid, &decoded); err == nil && validateAPKRemovalPreparationRefusal(decoded, request, invalid) == nil {
			t.Fatal("noncanonical, repeated or authority-shaped refusal was accepted")
		}
	}
}

func TestAPKPreparationIntentDiagnosticBoundariesRetainCausality(t *testing.T) {
	request := refusalRequestFixture()
	unknown := errors.New("unknown administrator path and private metadata")
	checks := []string{"intent-outside-peer", "intent-source-validation", "intent-record", "intent-boot-clock", "intent-source-custody", "intent-stopped-native", "intent-publication", "intent-cron-writer", "intent-activation-absence", "source-manifest", "source-archive-before", "source-inventory", "source-installed-root", "source-package-header", "source-executable", "source-native-executable", "source-startup", "stopped-launch-peer", "stopped-offer", "stopped-native-before", "stopped-native-after", "stopped-held-ofd", "stopped-original-snapshot"}
	for _, class := range checks {
		causal := apkRemovalPreparationCheckFailure(class, unknown)
		if !errors.Is(causal, unknown) || causal.Error() != unknown.Error() {
			t.Fatal("boundary changed its original cause", class)
		}
		r := newAPKRemovalPreparationRefusal(request, apkRemovalPreparationStageFailure("intent", causal))
		raw, err := apkExecutionJSON(r)
		if r.Stage != "intent" || r.Class != class || err != nil || validateAPKRemovalPreparationRefusal(r, request, raw) != nil || bytes.Contains(raw, []byte("administrator")) {
			t.Fatal("closed intent boundary was not retained", class, err)
		}
	}
	nested := apkRemovalPreparationCheckFailure("intent-source-validation", apkRemovalPreparationCheckFailure("source-startup", unknown))
	if got := apkRemovalPreparationRefusalClass(nested); got != "source-startup" {
		t.Fatal("nested concrete boundary was lost", got)
	}
	expired := apkRemovalPreparationCheckFailure("intent-boot-clock", errors.New("APK preparation original invocation deadline expired"))
	if got := apkRemovalPreparationRefusalClass(expired); got != "invocation-deadline" {
		t.Fatal("original boot deadline was not classified", got)
	}
	if got := apkRemovalPreparationRefusalClass(apkRemovalPreparationCheckFailure("unreviewed-private-class", unknown)); got != "unclassified" {
		t.Fatal("unreviewed class escaped", got)
	}
	if apkRemovalPreparationCheckFailure("intent-publication", nil) != nil {
		t.Fatal("successful check acquired a diagnostic error")
	}
}

func TestAPKPreparationIntentDiagnosticSelectsFixedLeafFromJoinedBoundaries(t *testing.T) {
	private := errors.New("private dynamic directory metadata")
	leaf := errors.New("retained removal configuration directory changed")
	causal := errors.Join(apkRemovalPreparationCheckFailure("intent-cron-writer", private), apkRemovalPreparationCheckFailure("intent-publication", leaf))
	if !errors.Is(causal, private) || !errors.Is(causal, leaf) {
		t.Fatal("joined causal error was not preserved")
	}
	r := newAPKRemovalPreparationRefusal(refusalRequestFixture(), apkRemovalPreparationStageFailure("intent", causal))
	raw, err := apkExecutionJSON(r)
	if err != nil || r.Stage != "intent" || r.Class != "publication-retained-directory" || bytes.Contains(raw, []byte("private dynamic")) {
		t.Fatal("fixed joined leaf was hidden or private metadata escaped", r.Class, err)
	}
}
