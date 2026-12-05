package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"syswarden-cli/pkg/system"
)

func nativeCommandReview(record string) *system.NativeUpdateReview {
	raw := []byte(record + "\n")
	sum := sha256.Sum256(raw)
	return &system.NativeUpdateReview{SHA256: hex.EncodeToString(sum[:]), Record: raw, RuntimeActivationPending: true}
}

func TestNativeUpdateCommandsSeparatePreparationExecutionAndRecovery(t *testing.T) {
	prep, exec, recovery := nativeCommandReview(`{"stage":"preparation"}`), nativeCommandReview(`{"stage":"execution"}`), nativeCommandReview(`{"stage":"recovery"}`)
	for _, name := range []string{"prepare", "review", "apply", "recover-review", "recover-approve"} {
		t.Run(name, func(t *testing.T) {
			called := ""
			operations := nativeUpdateOperations{
				prepare: func(_ context.Context, request system.NativeUpdateRequest) (*system.NativeUpdateReview, error) {
					called = "prepare"
					if request != (system.NativeUpdateRequest{Mode: "active", SourceBundle: "/private/source", SourceVersion: "v4.10.4", CandidateBundle: "/private/candidate", CandidateVersion: "v5.00.0"}) {
						t.Fatal("source/candidate selectors changed", request)
					}
					return prep, nil
				},
				review: func(_ context.Context, digest string) (*system.NativeUpdateReview, error) {
					called = "review"
					if digest != prep.SHA256 {
						t.Fatal("wrong preparation")
					}
					return exec, nil
				},
				apply: func(_ context.Context, digest string) (*system.NativeUpdateResult, error) {
					called = "apply"
					if digest != exec.SHA256 {
						t.Fatal("wrong execution")
					}
					return &system.NativeUpdateResult{ExecutionSHA256: digest, RuntimeActivationPending: true}, nil
				},
				recover: func(_ context.Context, digest, approval string) (*system.NativeUpdateReview, error) {
					called = "recover"
					if digest != exec.SHA256 || name == "recover-review" && approval != "" || name == "recover-approve" && approval != recovery.SHA256 {
						t.Fatal("wrong recovery binding")
					}
					return recovery, nil
				},
			}
			args := []string{name}
			switch name {
			case "prepare":
				args = append(args, "--mode", "active", "--source-bundle", "/private/source", "--source-version", "v4.10.4", "--candidate-bundle", "/private/candidate", "--candidate-version", "v5.00.0")
			case "review":
				args = append(args, prep.SHA256)
			case "apply":
				args = append(args, exec.SHA256)
			case "recover-review":
				args = []string{"recover", exec.SHA256}
			case "recover-approve":
				args = []string{"recover", exec.SHA256, "--approve", recovery.SHA256}
			}
			cmd := newNativeUpdateCommand(operations)
			var output bytes.Buffer
			cmd.SetArgs(args)
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			expected := name
			if strings.HasPrefix(name, "recover-") {
				expected = "recover"
			}
			if called != expected {
				t.Fatal("wrong operation", called)
			}
			if name == "review" && !strings.Contains(output.String(), "No package transaction performed") {
				t.Fatal("review claimed execution")
			}
			if name == "recover-review" && !strings.Contains(output.String(), "No recovery performed") {
				t.Fatal("recovery review claimed mutation")
			}
			if (name == "apply" || name == "recover-approve") && !strings.Contains(output.String(), "activation remains pending") {
				t.Fatal("native update implied activation")
			}
		})
	}
}

func TestNativeUpdateCommandsRejectAmbiguousInputsAndIncompleteResults(t *testing.T) {
	digest := strings.Repeat("a", 64)
	cases := [][]string{
		{"prepare"}, {"prepare", "--mode", "automatic"}, {"review"}, {"review", strings.Repeat("A", 64)},
		{"apply", "/tmp/" + digest}, {"apply", digest, digest}, {"recover", digest, "--approve="},
		{"recover", digest, "--approve", "abc"}, {"apply", digest, "--config", "/tmp/alternate"},
	}
	for _, args := range cases {
		called := false
		operations := nativeUpdateOperations{
			prepare: func(context.Context, system.NativeUpdateRequest) (*system.NativeUpdateReview, error) {
				called = true
				return nil, nil
			},
			review: func(context.Context, string) (*system.NativeUpdateReview, error) { called = true; return nil, nil },
			apply:  func(context.Context, string) (*system.NativeUpdateResult, error) { called = true; return nil, nil },
			recover: func(context.Context, string, string) (*system.NativeUpdateReview, error) {
				called = true
				return nil, nil
			},
		}
		cmd := newNativeUpdateCommand(operations)
		cmd.PersistentFlags().String("config", "", "fixture")
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.ExecuteContext(t.Context()); err == nil || called {
			t.Fatal("ambiguous input reached mutation", args, err, called)
		}
	}
	for _, name := range []string{"cancel", "nil", "wrong-digest", "false-pending", "refused"} {
		t.Run(name, func(t *testing.T) {
			called := false
			refused := errors.New("native refused")
			cmd := newNativeUpdateCommand(nativeUpdateOperations{apply: func(context.Context, string) (*system.NativeUpdateResult, error) {
				called = true
				if name == "refused" {
					return nil, refused
				}
				if name == "nil" {
					return nil, nil
				}
				result := &system.NativeUpdateResult{ExecutionSHA256: digest, RuntimeActivationPending: true}
				if name == "wrong-digest" {
					result.ExecutionSHA256 = strings.Repeat("b", 64)
				}
				if name == "false-pending" {
					result.RuntimeActivationPending = false
				}
				return result, nil
			}})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "cancel" {
				cancel()
			}
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			cmd.SetArgs([]string{"apply", digest})
			err := cmd.ExecuteContext(ctx)
			if err == nil || name == "cancel" && called || name == "refused" && !errors.Is(err, refused) {
				t.Fatal("incomplete native result accepted", err)
			}
			if strings.Contains(output.String(), "payload update completed") {
				t.Fatal("false success output")
			}
		})
	}
}

func TestNativeUpdateReviewsRequireExactRetainedBytes(t *testing.T) {
	valid := nativeCommandReview(`{"retained":true}`)
	for _, name := range []string{"nil", "changed-bytes", "changed-digest", "missing-pending"} {
		var review *system.NativeUpdateReview
		if name != "nil" {
			copy := *valid
			review = &copy
		}
		switch name {
		case "changed-bytes":
			review.Record = []byte("{}\n")
		case "changed-digest":
			review.SHA256 = strings.Repeat("f", 64)
		case "missing-pending":
			review.RuntimeActivationPending = false
		}
		if validNativeUpdateReview(review) {
			t.Fatal("unbound review accepted", name)
		}
	}
	if !validNativeUpdateReview(valid) {
		t.Fatal("exact record refused")
	}
}
