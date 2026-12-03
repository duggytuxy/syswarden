//go:build linux

package system

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

func nativeHistoricalRPMTestArtifact() updateArtifact {
	return updateArtifact{OS: "linux", Architecture: "amd64", Format: "rpm", Filename: "syswarden-4.10.4-1.x86_64.rpm",
		Size: 17303647, SHA256: "7e4a7a2bc0b4a9d7304c4e091547f8122da1c780b008a469117b7665c846b56c"}
}

func TestNativeRPMManifestNameBindsHistoricalSourceOnly(t *testing.T) {
	for _, state := range []string{"published-source", "candidate", "unknown-role", "other-version", "modern-implicit", "explicit-historical", "base-historical", "other-size", "other-digest", "other-file", "other-architecture", "other-format"} {
		t.Run(state, func(t *testing.T) {
			role, version, artifact := "source", "v4.10.4", nativeHistoricalRPMTestArtifact()
			switch state {
			case "candidate":
				role = "candidate"
			case "unknown-role":
				role = "installed"
			case "other-version":
				version = "v4.10.3"
			case "modern-implicit":
				version = "v5.00.0"
			case "explicit-historical":
				artifact.PackageName = "syswarden"
			case "base-historical":
				artifact.PackageName = "syswarden-base"
			case "other-size":
				artifact.Size++
			case "other-digest":
				artifact.SHA256 = strings.Repeat("a", 64)
			case "other-file":
				artifact.Filename = "other.rpm"
			case "other-architecture":
				artifact.Architecture = "other"
			case "other-format":
				artifact.Format = "deb"
			}
			name, err := nativeRPMManifestPackageName(role, version, artifact)
			if state == "published-source" {
				if err != nil || name != "syswarden" || artifact.PackageName != "" {
					t.Fatal("historical source name was not resolved independently of the signed field", name, err)
				}
			} else if err == nil || name != "" {
				t.Fatal("unsupported historical source or implicit candidate name accepted", name, err)
			}
		})
	}
	plan := nativeObservationInputsForUpdate(nativeRPMConsumerInstalledFixture(t, false))
	plan.Source.Version, plan.Source.Artifact = "v4.10.4", nativeHistoricalRPMTestArtifact()
	plan.PackageName, plan.Candidate.Artifact.PackageName = "syswarden", "syswarden"
	for _, trigger := range []string{"syswarden", "syswarden-base", "cronie"} {
		matched, err := nativeRPMTransactionPackageTriggerMatches(trigger, plan)
		if err != nil || matched != (trigger == "syswarden") {
			t.Fatal("historical transaction trigger name was not compared literally", matched, err)
		}
	}
	plan.Candidate.Artifact.PackageName = ""
	if _, err := nativeRPMTransactionPackageTriggerMatches("syswarden", plan); err == nil {
		t.Fatal("implicit candidate name supplied trigger identity")
	}
}

func TestNativeRPMUnrelatedPackageTriggersRemainObserved(t *testing.T) {
	for _, name := range []string{"cronie", "syswarden", "syswarden-base-extra", "libexample.so.1", "vendor+extension"} {
		t.Run(name, func(t *testing.T) {
			plan := nativeRPMConsumerInstalledFixture(t, false)
			nativeRPMConsumerTriggerFixture(t, plan, "TRIGGER", name)
			original, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan))
			if err != nil || !validSHA256(original) {
				t.Fatalf("unrelated trigger observation refused: %v", err)
			}
			h := &plan.rpmState.Headers[1]
			v := h.Tags["TRIGGERSCRIPTS"]
			v.Strings[0] = append(v.Strings[0], []byte("# changed unrelated script\n")...)
			h.Tags["TRIGGERSCRIPTS"] = v
			if _, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan)); err == nil {
				t.Fatal("changed trigger accepted with stale full-state proof")
			}
			nativeRPMConsumerSeal(t, plan.rpmState)
			changed, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan))
			if err != nil || !validSHA256(changed) || changed == original {
				t.Fatalf("unrelated trigger bytes disappeared from observation: %v", err)
			}
		})
	}
}

func TestNativeRPMSelectedPackageTriggersAlwaysRefused(t *testing.T) {
	for _, version := range []string{"", "0", "99.0.0"} {
		for _, flags := range []uint64{65536, 131072, 262144, 33554432, 65536 | 4} {
			t.Run(version+"/"+strconv.FormatUint(flags, 10), func(t *testing.T) {
				plan := nativeRPMConsumerInstalledFixture(t, false)
				nativeRPMConsumerTriggerFixture(t, plan, "TRIGGER", plan.PackageName)
				h := &plan.rpmState.Headers[1]
				v := h.Tags["TRIGGERVERSION"]
				v.Strings = [][]byte{[]byte(version)}
				h.Tags["TRIGGERVERSION"] = v
				f := h.Tags["TRIGGERFLAGS"]
				f.Numbers = []uint64{flags}
				h.Tags["TRIGGERFLAGS"] = f
				nativeRPMConsumerSeal(t, plan.rpmState)
				if value, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan)); err == nil || value != "" {
					t.Fatalf("selected package trigger gained version/phase authority: %v", err)
				}
			})
		}
	}
}

func TestNativeRPMPackageTriggerAmbiguityAndCancellationRefused(t *testing.T) {
	for _, name := range []string{"", "../syswarden", "syswarden*", "syswarden base", "syswarden\nbase", string([]byte{0xff}), strings.Repeat("a", 513)} {
		t.Run(name, func(t *testing.T) {
			plan := nativeRPMConsumerInstalledFixture(t, false)
			nativeRPMConsumerTriggerFixture(t, plan, "TRIGGER", name)
			if value, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan)); err == nil || value != "" {
				t.Fatalf("ambiguous trigger name accepted: %v", err)
			}
		})
	}
	plan := nativeRPMConsumerInstalledFixture(t, false)
	nativeRPMConsumerTriggerFixture(t, plan, "TRIGGER", "unrelated")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := observeNativeRPMTriggers(ctx, nativeObservationInputsForUpdate(plan)); err == nil {
		t.Fatal("cancelled observation accepted")
	}
}

func TestNativeRPMPackageTriggerBothRolesRemainBound(t *testing.T) {
	for _, identity := range []string{baseNativePackageName, compatibilityNativePackageName} {
		t.Run(identity, func(t *testing.T) {
			plan := nativeObservationInputsForUpdate(nativeRPMConsumerInstalledFixture(t, false))
			plan.PackageName = identity
			plan.Source.Artifact.PackageName = identity
			plan.Candidate.Artifact.PackageName = identity
			for _, name := range []string{baseNativePackageName, compatibilityNativePackageName, "syswarden-base-extra", "administrator"} {
				matched, err := nativeRPMTransactionPackageTriggerMatches(name, plan)
				if err != nil || matched != (name == identity) {
					t.Fatalf("wrong exact package-name classification for %q: %v", name, err)
				}
			}
			for _, change := range []string{"format", "identity", "source", "candidate"} {
				t.Run(change, func(t *testing.T) {
					copy := *plan
					switch change {
					case "format":
						copy.Format = packageFormatDEB
					case "identity":
						copy.PackageName = "unrelated"
					case "source":
						copy.Source.Artifact.PackageName = "other"
					case "candidate":
						copy.Candidate.Artifact.PackageName = "other"
					}
					if matched, err := nativeRPMTransactionPackageTriggerMatches("administrator", &copy); err == nil || matched {
						t.Fatal("unbound package role accepted")
					}
				})
			}
		})
	}
	if matched, err := nativeRPMTransactionPackageTriggerMatches("administrator", nil); err == nil || matched {
		t.Fatal("absent plan accepted")
	}
}
