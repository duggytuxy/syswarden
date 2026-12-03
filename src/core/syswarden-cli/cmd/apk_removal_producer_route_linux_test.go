//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/system"
	"testing"
)

func TestAPKRemovalPublicProducerInspectionSelectorAndAuthority(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, kind := range []string{"prepared", "empty", "partial", "original-conflict", "manager-conflict", "three-selectors", "empty-selector", "uppercase", "traversal", "apply", "extra-arg", "nil", "error", "schema", "candidate", "package", "state", "count", "missing-debt", "tail", "release", "live", "consumer", "journal", "recovery", "mutation", "ack"} {
		t.Run(kind, func(t *testing.T) {
			calls, oldCalls := 0, 0
			cmd := newAPKRemovalInspectionCommandWithProducer(func(context.Context, string) (*system.APKRemovalRecoveryReview, error) {
				oldCalls++
				return nil, errors.New("wrong original route")
			}, func(context.Context, string) (*system.APKRemovalManagerReview, error) {
				oldCalls++
				return nil, errors.New("wrong manager route")
			}, func(ctx context.Context, got string) (*system.APKRemovalProducerReview, error) {
				calls++
				if ctx == nil || got != digest {
					t.Fatal("unbound producer selector")
				}
				r := &system.APKRemovalProducerReview{Schema: "syswarden-apk-removal-producer-review/v1", CandidateSHA256: digest, PackageName: "syswarden-base", State: "prepared-recorded", IntentObserved: true, OriginalLeaves: 8, PayloadObserved: true, PreparedObserved: true, RecoveryRequired: true}
				switch kind {
				case "empty":
					r.State = "producer-directory-only"
					r.IntentObserved = false
					r.OriginalLeaves = 0
					r.PayloadObserved = false
					r.PreparedObserved = false
				case "partial":
					r.State = "original-prefix"
					r.OriginalLeaves = 2
					r.PayloadObserved = false
					r.PreparedObserved = false
				case "nil":
					return nil, nil
				case "error":
					return nil, errors.New("retained producer refused")
				case "schema":
					r.Schema = "other"
				case "candidate":
					r.CandidateSHA256 = strings.Repeat("b", 64)
				case "package":
					r.PackageName = "unrelated"
				case "state":
					r.State = "recovered"
				case "count":
					r.OriginalLeaves = 9
				case "missing-debt":
					r.RecoveryRequired = false
				case "tail":
					r.TailIndependentlyAuthenticated = true
				case "release":
					r.OriginalReleaseAuthenticated = true
				case "live":
					r.LiveCustody = true
				case "consumer":
					r.ConsumerExclusion = true
				case "journal":
					r.ActionableJournal = true
				case "recovery":
					r.RecoveryAuthorized = true
				case "mutation":
					r.MutationAuthorized = true
				case "ack":
					r.HookAcknowledgmentAuthorized = true
				}
				return r, nil
			})
			args := []string{"--producer-candidate-sha256", digest}
			switch kind {
			case "original-conflict":
				args = append(args, "--original-sha256", digest)
			case "manager-conflict":
				args = append(args, "--manager-candidate-sha256", digest)
			case "three-selectors":
				args = append(args, "--original-sha256", digest, "--manager-candidate-sha256", digest)
			case "empty-selector":
				args[1] = ""
			case "uppercase":
				args[1] = strings.ToUpper(digest)
			case "traversal":
				args[1] = "../" + digest
			case "apply":
				args = append(args, "--apply")
			case "extra-arg":
				args = append(args, "remove")
			}
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			valid := kind == "prepared" || kind == "empty" || kind == "partial"
			if (err == nil) != valid || oldCalls != 0 {
				t.Fatal("public archival route escaped its boundary", kind, err)
			}
			if valid && (calls != 1 || !strings.Contains(out.String(), "Recovery remains required") || !strings.Contains(out.String(), `"hook_acknowledgment_authorized": false`)) {
				t.Fatal("missing archival debt guidance", out.String())
			}
			if strings.Contains(kind, "conflict") || kind == "three-selectors" || kind == "empty-selector" || kind == "uppercase" || kind == "traversal" || kind == "apply" || kind == "extra-arg" {
				if calls != 0 {
					t.Fatal("invalid selector reached host reader")
				}
			}
		})
	}
}
