package cmd

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

func TestAPKHistoricalPrepareRequiresExplicitPairedSourceAndCandidate(t *testing.T) {
	for _, active := range []bool{false, true} {
		for _, test := range []struct {
			name  string
			flags []string
			want  bool
		}{
			{"complete", []string{"--qualification-bundle", "/private/candidate", "--candidate-version", "v5.00.1", "--source-bundle", "/private/source", "--source-version", "v4.10.4"}, true},
			{"source-only", []string{"--source-bundle", "/private/source", "--source-version", "v4.10.4"}, false},
			{"missing-source-version", []string{"--qualification-bundle", "/private/candidate", "--candidate-version", "v5.00.1", "--source-bundle", "/private/source"}, false},
			{"missing-source-bundle", []string{"--qualification-bundle", "/private/candidate", "--candidate-version", "v5.00.1", "--source-version", "v4.10.4"}, false},
			{"wrong-source", []string{"--qualification-bundle", "/private/candidate", "--candidate-version", "v5.00.1", "--source-bundle", "/private/source", "--source-version", "v4.10.3"}, false},
			{"noncanonical-source", []string{"--qualification-bundle", "/private/candidate", "--candidate-version", "v5.00.1", "--source-bundle", "/private/source", "--source-version", "4.10.4"}, false},
			{"empty-source", []string{"--source-bundle="}, false},
		} {
			name := "inactive/" + test.name
			if active {
				name = "active/" + test.name
			}
			t.Run(name, func(t *testing.T) {
				calls := 0
				ordinary := func(context.Context, string, string) error {
					t.Fatal("historical input reached ordinary preparation")
					return nil
				}
				historical := func(_ context.Context, candidate, version, source, sourceVersion string) error {
					calls++
					if candidate != "/private/candidate" || version != "v5.00.1" || source != "/private/source" || sourceVersion != "v4.10.4" {
						t.Fatal("source/candidate selectors changed")
					}
					digest := strings.Repeat("a", 64)
					return &system.APKTransitionApprovalRequiredError{PlanSHA256: digest, Directory: "/var/backups/syswarden-apk-transitions-v1/" + digest}
				}
				var command *cobra.Command
				if active {
					command = newActiveAPKUpdateCommand(activeAPKOperations{prepare: ordinary, prepareHistorical: historical})
				} else {
					command = newInactiveAPKUpdateCommand(inactiveAPKOperations{prepare: ordinary, prepareHistorical: historical})
				}
				var output bytes.Buffer
				command.SetOut(&output)
				command.SetErr(&output)
				command.SetArgs(append([]string{"prepare"}, test.flags...))
				err := command.ExecuteContext(t.Context())
				if (err == nil) != test.want || calls != map[bool]int{false: 0, true: 1}[test.want] {
					t.Fatal("unexpected historical preparation routing", err, calls)
				}
				if test.want && (!strings.Contains(output.String(), "same authenticated external candidate executable") || !strings.Contains(output.String(), "No package transaction performed")) {
					t.Fatal("historical preparation omitted executable custody guidance", output.String())
				}
			})
		}
	}
}

func TestAPKSourceRecoveryDoesNotClaimCandidateInstallation(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "inactive", true: "active"}[active], func(t *testing.T) {
			digest := strings.Repeat("a", 64)
			approved := strings.Repeat("b", 64)
			var command *cobra.Command
			if active {
				command = newActiveAPKUpdateCommand(activeAPKOperations{recover: func(context.Context, string, string) (*system.APKActiveRecoveryReview, error) {
					return &system.APKActiveRecoveryReview{SHA256: approved, Record: []byte("{}\n"), SourceRestoration: true}, nil
				}})
			} else {
				command = newInactiveAPKUpdateCommand(inactiveAPKOperations{recover: func(context.Context, string, string) (*system.APKInactiveRecoveryReview, error) {
					return &system.APKInactiveRecoveryReview{SHA256: approved, Record: []byte("{}\n"), SourceRestoration: true}, nil
				}})
			}
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs([]string{"recover", digest, "--approve", approved})
			if err := command.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), "candidate was not installed") || strings.Contains(output.String(), "activation is still pending") {
				t.Fatal("source recovery claimed candidate success", output.String())
			}
		})
	}
}
