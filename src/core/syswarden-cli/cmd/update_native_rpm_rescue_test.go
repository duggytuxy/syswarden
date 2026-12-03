package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"syswarden-cli/pkg/system"
)

func TestRPMRescueCommandsBindReviewedBytesAndSelectors(t *testing.T) {
	ordinary := nativeCommandReview(`{"ordinary":true}`)
	rescue := nativeCommandReview(`{"execution_authorized":false}`)
	pair := []string{"--source-bundle", "/source", "--candidate-bundle", "/candidate"}
	prepare := append([]string{"prepare", "--source-version", "v7.20.1", "--candidate-version", "v7.20.2"}, pair...)
	verify := append([]string{"verify-scope", "--review-file", "/review", "--approve", ordinary.SHA256}, pair...)
	for _, tc := range []struct {
		name  string
		args  []string
		stage string
		want  *system.NativeUpdateReview
	}{
		{"ordinary", prepare, "prepare", ordinary},
		{"rescue", verify, "verify", rescue},
		{"missing package", prepare[:len(prepare)-2], "", nil},
		{"missing approval", append([]string{"verify-scope", "--review-file", "/review"}, pair...), "", nil},
		{"malformed approval", append([]string{"verify-scope", "--review-file", "/review", "--approve", "invalid"}, pair...), "", nil},
		{"foreign configuration", append(append([]string{}, verify...), "--config", "/elsewhere"), "", nil},
		{"online option", append(append([]string{}, prepare...), "--mode", "active"), "", nil},
		{"mutating command", []string{"apply", ordinary.SHA256}, "", nil},
		{"bad result", prepare, "prepare", nil},
		{"coordinator refusal", verify, "verify", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			var called string
			group := newNativeRPMRescueCommand(func(_ context.Context, req system.NativeUpdateRequest) (*system.NativeUpdateReview, error) {
				called = "prepare"
				if req != (system.NativeUpdateRequest{Mode: "inactive", SourceBundle: "/source", CandidateBundle: "/candidate", SourceVersion: "v7.20.1", CandidateVersion: "v7.20.2"}) {
					t.Fatal("wrong package pair")
				}
				if tc.name == "bad result" {
					broken := *ordinary
					broken.SHA256 = strings.Repeat("a", 64)
					return &broken, nil
				}
				return ordinary, nil
			}, func(_ context.Context, path, digest, src, dst string) (*system.NativeUpdateReview, error) {
				called = "verify"
				if path != "/review" || digest != ordinary.SHA256 || src != "/source" || dst != "/candidate" {
					t.Fatal("wrong approval or pair")
				}
				if tc.name == "coordinator refusal" {
					return nil, errors.New("refused")
				}
				return rescue, nil
			})
			group.PersistentFlags().String("config", "", "fixture")
			group.SilenceUsage = true
			group.SilenceErrors = true
			group.SetArgs(tc.args)
			group.SetOut(&out)
			group.SetErr(&diagnostics)
			err := group.ExecuteContext(t.Context())
			if tc.stage != called {
				t.Fatalf("called %q, wanted %q", called, tc.stage)
			}
			if tc.want == nil {
				if err == nil || out.Len() != 0 || diagnostics.Len() != 0 {
					t.Fatal("invalid review or command appeared to succeed")
				}
				return
			}
			if err != nil || !bytes.Equal(out.Bytes(), tc.want.Record) || diagnostics.String() != "Review SHA-256: "+tc.want.SHA256+"\n" {
				t.Fatal("review output and digest differ", err)
			}
		})
	}
}
