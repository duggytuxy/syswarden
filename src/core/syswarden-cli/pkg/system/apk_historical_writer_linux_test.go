//go:build linux

package system

import (
	"strings"
	"syscall"
	"testing"
)

func apkHistoricalFenceFixture(t *testing.T) (apkExecutionPlan, nativeActivationBindingPlan, apkNativeHandoffRecord, []byte, []byte) {
	t.Helper()
	sum := strings.Repeat("a", 64)
	original := nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFREG | 0750, Links: 1, Size: 128, ModifiedSec: 3, ChangedSec: 4}, SHA256: sum}
	proposal := &apkOriginalPayloadProposal{Schema: apkOriginalPayloadSchema, Purpose: "retained-original-runtime-evidence-only", PayloadSHA256: sum}
	for _, name := range []string{"bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json"} {
		proposal.Files = append(proposal.Files, apkOriginalPayloadEntry{name, original.Identity, sum})
	}
	payload, err := apkExecutionJSON(proposal)
	if err != nil {
		t.Fatal(err)
	}
	plan := apkExecutionPlan{Schema: apkExecutionSchema, SourceExecutableFence: nativeHistoricalExecutionFence, OriginalPayload: proposal, OriginalPayloadSHA256: apkTransitionDigest(payload)}
	effects := nativeActivationBindingPlan{Installed: nativeActivationRuntimeSnapshot{CLI: original}}
	handoff := apkNativeHandoffRecord{Schema: apkNativeHandoffSchema, PlanSHA256: strings.Repeat("b", 64)}
	handoffRaw, err := apkExecutionJSON(handoff)
	if err != nil {
		t.Fatal(err)
	}
	intent := apkHistoricalFenceIntent{"syswarden-apk-source-fence-intent/v1", handoff.PlanSHA256, apkTransitionDigest(handoffRaw), handoff.Coordinator, nativeHistoricalExecutableIntent{"syswarden-native-executable-fence/v1", nativeHistoricalExecutionFence, qualificationPackageCLIPath, original, original.Identity.Mode &^ 0111}}
	intentRaw, err := apkExecutionJSON(intent)
	if err != nil {
		t.Fatal(err)
	}
	actual := original
	actual.Identity.Mode &^= 0111
	actual.Identity.ChangedSec++
	fencedRaw, err := apkExecutionJSON(nativeUpdateHistoricalFenced{"syswarden-apk-source-fenced/v1", handoff.PlanSHA256, apkTransitionDigest(intentRaw), actual})
	if err != nil {
		t.Fatal(err)
	}
	return plan, effects, handoff, intentRaw, fencedRaw
}

func TestAPKHistoricalFenceBindsExactOriginalAndHandoff(t *testing.T) {
	for _, change := range []string{"none", "source", "candidate", "handoff", "mode", "bytes", "link", "intent", "ordinary"} {
		t.Run(change, func(t *testing.T) {
			plan, effects, handoff, intentRaw, fencedRaw := apkHistoricalFenceFixture(t)
			switch change {
			case "source":
				effects.Installed.CLI.Identity.Inode++
			case "candidate":
				plan.SourceExecutableFence = "unqualified"
			case "handoff":
				handoff.PlanSHA256 = strings.Repeat("c", 64)
			case "intent":
				intentRaw = append(intentRaw, '\n')
			case "ordinary":
				plan.SourceExecutableFence = ""
			case "mode", "bytes", "link":
				var fenced nativeUpdateHistoricalFenced
				if err := decodeAPKTransitionJSON(fencedRaw, &fenced); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "mode":
					fenced.Executable.Identity.Mode |= 0100
				case "bytes":
					fenced.Executable.SHA256 = strings.Repeat("c", 64)
				case "link":
					fenced.Executable.Identity.Links++
				}
				var err error
				fencedRaw, err = apkExecutionJSON(fenced)
				if err != nil {
					t.Fatal(err)
				}
			}
			err := validateAPKHistoricalFenceRecords(plan, effects, handoff, apkTransitionDigest(fencedRaw), intentRaw, fencedRaw)
			if (err == nil) != (change == "none") {
				t.Fatal("unexpected historical fence validation", err)
			}
		})
	}
}

func TestAPKHistoricalOriginalCLIRequiresExactCompleteRetainedPayload(t *testing.T) {
	for _, change := range []string{"none", "nil", "digest", "missing", "duplicate", "owner", "mode", "links", "foreign"} {
		t.Run(change, func(t *testing.T) {
			plan, effects, _, _, _ := apkHistoricalFenceFixture(t)
			switch change {
			case "nil":
				plan.OriginalPayload = nil
			case "missing":
				plan.OriginalPayload.Files = plan.OriginalPayload.Files[1:]
			case "duplicate":
				plan.OriginalPayload.Files = append(plan.OriginalPayload.Files, plan.OriginalPayload.Files[0])
			case "owner":
				plan.OriginalPayload.Files[0].Identity.UID++
			case "mode":
				plan.OriginalPayload.Files[0].Identity.Mode = syscall.S_IFREG | 0777
			case "links":
				plan.OriginalPayload.Files[0].Identity.Links++
			case "foreign":
				plan.OriginalPayload.Files[0].Path = "administrator"
			}
			raw, err := apkExecutionJSON(plan.OriginalPayload)
			if err != nil {
				t.Fatal(err)
			}
			plan.OriginalPayloadSHA256 = apkTransitionDigest(raw)
			if change == "digest" {
				plan.OriginalPayloadSHA256 = strings.Repeat("d", 64)
			}
			original, err := apkHistoricalOriginalCLI(plan)
			if (err == nil) != (change == "none") {
				t.Fatal("unexpected original payload validation", err)
			}
			if err == nil && original != effects.Installed.CLI {
				t.Fatal("original identity changed")
			}
		})
	}
}
