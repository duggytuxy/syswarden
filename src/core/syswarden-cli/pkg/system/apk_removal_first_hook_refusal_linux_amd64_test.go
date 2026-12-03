//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// This fixture is comparison data only. The receiver separately authenticates
// the original live peer and descriptor transfer. No decoded refusal is an
// owner, a held-phase receipt or permission to advance or restore anything.
func apkFirstHookRefusalRequestFixture() apkRemovalFirstHookExchange {
	intent := apkRemovalFirstHookIntent{
		Schema: apkRemovalFirstHookIntentSchema, Challenge: strings.Repeat("1", 64),
		ScopeSHA256: strings.Repeat("2", 64), SnapshotSHA256: strings.Repeat("3", 64),
		Keeper:            apkNativeProcess{PID: 101, ParentPID: 100, Start: 110},
		Supervisor:        apkNativeProcess{PID: 102, ParentPID: 101, Start: 120},
		Native:            apkNativeProcess{PID: 103, ParentPID: 102, Start: 130},
		GatePath:          apkTransitionGateDirectory + "/" + apkRemovalGateName,
		GateContent:       []byte("synthetic exact comparison bytes\n"),
		BindingPath:       apkRemovalFirstHookRoot + "/binding.json",
		SocketPath:        apkRemovalFirstHookRoot + "/hook.sock",
		HooksBeforeSHA256: strings.Repeat("4", 64), DeadlineBootNano: 300000000001,
	}
	binding := apkRemovalFirstHookBinding{
		Schema: apkRemovalFirstHookBindingSchema, Intent: intent,
		IntentSHA256: strings.Repeat("5", 64), PlanSHA256: strings.Repeat("6", 64),
		Plan: apkRemovalBarrierPlan{SnapshotSHA256: intent.SnapshotSHA256,
			Supervisor: intent.Supervisor, Native: intent.Native,
			Helper:        nativeActivationRuntimeFile{SHA256: strings.Repeat("7", 64)},
			RuntimeSHA256: strings.Repeat("8", 64), StartupSHA256: strings.Repeat("9", 64),
			Warnings: []string{}},
	}
	return apkRemovalFirstHookExchange{Schema: apkRemovalFirstHookExchangeSchema, Operation: "advance", Binding: binding}
}

func apkFirstHookRefusalRaw(t *testing.T, packet apkRemovalFirstHookExchange) []byte {
	t.Helper()
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func apkFirstHookRefusalClone(t *testing.T, packet apkRemovalFirstHookExchange) apkRemovalFirstHookExchange {
	t.Helper()
	var copied apkRemovalFirstHookExchange
	if err := decodeAPKTransitionJSON(apkFirstHookRefusalRaw(t, packet), &copied); err != nil {
		t.Fatal(err)
	}
	return copied
}

func TestAPKRemovalFirstHookRefusalRejectsDetachedPacket(t *testing.T) {
	request := apkFirstHookRefusalRequestFixture()
	valid := apkRemovalFirstHookExchange{Schema: request.Schema, Operation: "refused", Binding: request.Binding,
		Refusal: &apkRemovalFirstHookRefusal{Stage: "first-hook-await-prompt", Class: "permission"}}
	if err := validateAPKRemovalFirstHookRefusal(valid, request, apkFirstHookRefusalRaw(t, valid), 0); err != nil {
		t.Fatal("exact comparison fixture rejected", err)
	}
	tests := []struct {
		name string
		edit func(*apkRemovalFirstHookExchange)
	}{
		{"schema", func(p *apkRemovalFirstHookExchange) { p.Schema += "/other" }},
		{"held-outcome", func(p *apkRemovalFirstHookExchange) { p.Operation = "held" }},
		{"advance-outcome", func(p *apkRemovalFirstHookExchange) { p.Operation = "advance" }},
		{"missing-refusal", func(p *apkRemovalFirstHookExchange) { p.Refusal = nil }},
		{"mixed-held", func(p *apkRemovalFirstHookExchange) { p.Held = &apkRemovalFirstHookHeld{} }},
		{"unknown-stage", func(p *apkRemovalFirstHookExchange) { p.Refusal.Stage = "private-owner-stage" }},
		{"unknown-class", func(p *apkRemovalFirstHookExchange) { p.Refusal.Class = "private-error-value" }},
		{"empty-stage", func(p *apkRemovalFirstHookExchange) { p.Refusal.Stage = "" }},
		{"empty-class", func(p *apkRemovalFirstHookExchange) { p.Refusal.Class = "" }},
		{"oversized-class", func(p *apkRemovalFirstHookExchange) { p.Refusal.Class = strings.Repeat("x", 1<<20) }},
		{"binding-schema", func(p *apkRemovalFirstHookExchange) { p.Binding.Schema += "/other" }},
		{"intent-schema", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.Schema += "/other" }},
		{"challenge", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.Challenge = strings.Repeat("a", 64) }},
		{"approval", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.ScopeSHA256 = strings.Repeat("b", 64) }},
		{"snapshot", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.SnapshotSHA256 = strings.Repeat("c", 64) }},
		{"keeper-generation", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.Keeper.Start++ }},
		{"supervisor-generation", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.Supervisor.Start++ }},
		{"native-generation", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.Native.Start++ }},
		{"native-parent", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.Native.ParentPID++ }},
		{"gate-path", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.GatePath += "-other" }},
		{"gate-bytes", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.GateContent[0] ^= 1 }},
		{"binding-path", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.BindingPath += "-other" }},
		{"socket-path", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.SocketPath += "-other" }},
		{"hooks-before", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.HooksBeforeSHA256 = strings.Repeat("d", 64) }},
		{"deadline", func(p *apkRemovalFirstHookExchange) { p.Binding.Intent.DeadlineBootNano++ }},
		{"intent-digest", func(p *apkRemovalFirstHookExchange) { p.Binding.IntentSHA256 = strings.Repeat("e", 64) }},
		{"plan-digest", func(p *apkRemovalFirstHookExchange) { p.Binding.PlanSHA256 = strings.Repeat("f", 64) }},
		{"plan-native", func(p *apkRemovalFirstHookExchange) { p.Binding.Plan.Native.PID++ }},
		{"plan-helper", func(p *apkRemovalFirstHookExchange) { p.Binding.Plan.Helper.SHA256 = strings.Repeat("a", 64) }},
		{"plan-runtime", func(p *apkRemovalFirstHookExchange) { p.Binding.Plan.RuntimeSHA256 = strings.Repeat("b", 64) }},
		{"plan-startup", func(p *apkRemovalFirstHookExchange) { p.Binding.Plan.StartupSHA256 = strings.Repeat("c", 64) }},
		{"plan-warnings", func(p *apkRemovalFirstHookExchange) { p.Binding.Plan.Warnings = []string{"new warning"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packet := apkFirstHookRefusalClone(t, valid)
			test.edit(&packet)
			if err := validateAPKRemovalFirstHookRefusal(packet, request, apkFirstHookRefusalRaw(t, packet), 0); err == nil {
				t.Fatal("detached refusal accepted")
			}
		})
	}
	for _, edit := range []func(*apkRemovalFirstHookExchange){
		func(p *apkRemovalFirstHookExchange) { p.Schema += "/other" },
		func(p *apkRemovalFirstHookExchange) { p.Operation = "held" },
		func(p *apkRemovalFirstHookExchange) { p.Held = &apkRemovalFirstHookHeld{} },
		func(p *apkRemovalFirstHookExchange) {
			p.Refusal = &apkRemovalFirstHookRefusal{Stage: "first-hook-preflight", Class: "unclassified"}
		},
	} {
		changed := apkFirstHookRefusalClone(t, request)
		edit(&changed)
		if err := validateAPKRemovalFirstHookRefusal(valid, changed, apkFirstHookRefusalRaw(t, valid), 0); err == nil {
			t.Fatal("refusal accepted a substituted original request kind")
		}
	}
	for _, count := range []int{-1, 1, 2, 1024} {
		if err := validateAPKRemovalFirstHookRefusal(valid, request, apkFirstHookRefusalRaw(t, valid), count); err == nil {
			t.Fatal("refusal accepted a nonzero descriptor count", count)
		}
	}
}

func TestAPKRemovalFirstHookRefusalRejectsAmbiguousEncoding(t *testing.T) {
	request := apkFirstHookRefusalRequestFixture()
	packet := apkRemovalFirstHookExchange{Schema: request.Schema, Operation: "refused", Binding: request.Binding,
		Refusal: &apkRemovalFirstHookRefusal{Stage: "first-hook-preflight", Class: "unclassified"}}
	raw := apkFirstHookRefusalRaw(t, packet)
	invalid := [][]byte{
		append([]byte(" "), raw...), append(append([]byte(nil), raw...), '\n'),
		append(append([]byte(nil), raw...), raw...),
		bytes.Replace(raw, []byte(`"operation":"refused"`), []byte(`"operation":"held","operation":"refused"`), 1),
		bytes.Replace(raw, []byte(`"refusal":`), []byte(`"scope":{},"refusal":`), 1),
		bytes.Replace(raw, []byte(`"refusal":`), []byte(`"hook_acknowledged":true,"refusal":`), 1),
		bytes.Replace(raw, []byte(`"refusal":`), []byte(`"held":null,"refusal":`), 1),
	}
	for i, encoded := range invalid {
		if bytes.Equal(encoded, raw) {
			t.Fatal("encoding mutation did not change the original", i)
		}
		var decoded apkRemovalFirstHookExchange
		if err := decodeAPKTransitionJSON(encoded, &decoded); err == nil && validateAPKRemovalFirstHookRefusal(decoded, request, encoded, 0) == nil {
			t.Fatal("ambiguous refusal encoding accepted", i)
		}
	}
}

func TestAPKRemovalFirstHookRefusalDoesNotSerializePrivateCause(t *testing.T) {
	request := apkFirstHookRefusalRequestFixture()
	before := apkFirstHookRefusalRaw(t, request)
	secret := "private-administrator-path\n\x1b[31m"
	packet := newAPKRemovalFirstHookRefusal(request, errors.New(secret))
	raw := apkFirstHookRefusalRaw(t, packet)
	if packet.Operation != "refused" || packet.Held != nil || packet.Refusal == nil || packet.Refusal.Class != "unclassified" || !reflect.DeepEqual(packet.Binding, request.Binding) || bytes.Contains(raw, []byte("private-administrator")) {
		t.Fatal("refusal changed its binding or exposed an operational cause")
	}
	if err := validateAPKRemovalFirstHookRefusal(packet, request, raw, 0); err != nil {
		t.Fatal("closed-code refusal rejected", err)
	}
	if !bytes.Equal(before, apkFirstHookRefusalRaw(t, request)) {
		t.Fatal("diagnostic construction changed the original request")
	}
}

func TestAPKRemovalFirstHookRefusalPreservesPhaseAcrossCleanup(t *testing.T) {
	request := apkFirstHookRefusalRequestFixture()
	stages := []string{"first-hook-preflight", "first-hook-attach", "first-hook-advance", "first-hook-await-prompt", "first-hook-confirm", "first-hook-accept", "first-hook-observe", "first-hook-phase", "first-hook-send"}
	cause := errors.New("APK original process generation or executable differs")
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			wrapped := apkRemovalPreparationStageFailure(stage, cause)
			if !errors.Is(wrapped, cause) || wrapped.Error() != cause.Error() {
				t.Fatal("phase wrapper lost the original local cause")
			}
			packet := newAPKRemovalFirstHookRefusal(request, wrapped)
			if packet.Refusal == nil || packet.Refusal.Stage != stage || packet.Refusal.Class != "process-handle-07" {
				t.Fatal("original fixed phase and class were not retained")
			}
			if err := validateAPKRemovalFirstHookRefusal(packet, request, apkFirstHookRefusalRaw(t, packet), 0); err != nil {
				t.Fatal(err)
			}
			// The real caller creates this private error only after credential,
			// canonical packet and zero-descriptor checks. This data test proves
			// later cleanup cannot replace that already validated diagnosis.
			remote := &apkRemovalFirstHookRefusalError{refusal: *packet.Refusal}
			for _, combined := range []error{
				errors.Join(remote, context.Canceled),
				errors.Join(context.DeadlineExceeded, remote),
				apkRemovalPreparationStageFailure("operation", errors.Join(errors.New("private-cleanup-detail"), remote, context.Canceled)),
			} {
				outer := newAPKRemovalPreparationRefusal(refusalRequestFixture(), combined)
				if outer.Stage != stage || outer.Class != "process-handle-07" || apkRemovalPreparationRefusalClass(combined) != "process-handle-07" {
					t.Fatal("joined cleanup replaced the original authenticated phase refusal")
				}
				raw, err := apkExecutionJSON(outer)
				if err != nil || validateAPKRemovalPreparationRefusal(outer, refusalRequestFixture(), raw) != nil || bytes.Contains(raw, []byte("private-cleanup")) {
					t.Fatal("outer diagnostic leaked detail or lost its exact request binding", err)
				}
			}
		})
	}
	for _, entry := range []struct {
		cause error
		class string
	}{{context.Canceled, "canceled"}, {context.DeadlineExceeded, "deadline"}} {
		packet := newAPKRemovalFirstHookRefusal(request, apkRemovalPreparationStageFailure("first-hook-await-prompt", entry.cause))
		if packet.Refusal.Stage != "first-hook-await-prompt" || packet.Refusal.Class != entry.class {
			t.Fatal("original cancellation class changed")
		}
	}
}

func TestAPKRemovalFirstHookRefusalFixedLeavesStayPrivate(t *testing.T) {
	request := apkFirstHookRefusalRequestFixture()
	for _, test := range []struct{ message, class string }{
		{"APK native stdin differs from the retained blocking self-writer pipe", "first-hook-prompt-stdin"},
		{"APK removal summary is incomplete or outside the admitted single-removal format", "first-hook-prompt-summary"},
		{"APK guarded stdout or stderr lost its original append-only inode", "first-hook-output-descriptor"},
		{"APK first-hook exec arguments differ from the exact original interpreter entry", "first-hook-helper-argv"},
	} {
		cause := errors.New(test.message)
		wrapped := apkRemovalPreparationStageFailure("first-hook-await-prompt", fmt.Errorf("private-local-detail: %w", cause))
		packet := newAPKRemovalFirstHookRefusal(request, wrapped)
		raw := apkFirstHookRefusalRaw(t, packet)
		if packet.Refusal.Stage != "first-hook-await-prompt" || packet.Refusal.Class != test.class || !errors.Is(wrapped, cause) || bytes.Contains(raw, []byte("private-local")) || bytes.Contains(raw, []byte(test.message)) {
			t.Fatal("fixed leaf was lost or serialized an operational message", test.class)
		}
		if err := validateAPKRemovalFirstHookRefusal(packet, request, raw, 0); err != nil {
			t.Fatal(err)
		}
	}
	packet := newAPKRemovalFirstHookRefusal(request, apkRemovalPreparationStageFailure("private-unreviewed-stage", errors.New("private-unreviewed-error")))
	raw := apkFirstHookRefusalRaw(t, packet)
	if packet.Refusal.Stage != "first-hook-preflight" || packet.Refusal.Class != "unclassified" || bytes.Contains(raw, []byte("private-unreviewed")) {
		t.Fatal("unknown stage or cause escaped the fixed fallback")
	}
}
