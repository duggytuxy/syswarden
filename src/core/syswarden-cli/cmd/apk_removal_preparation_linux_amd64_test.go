//go:build linux && amd64

package cmd

import (
	"context"
	"errors"
	"io"
	"strings"
	"syswarden-cli/pkg/system"
	"testing"

	"github.com/spf13/cobra"
)

func TestAPKPreparationCommandRequiresExplicitSeparateOperation(t *testing.T) {
	for _, values := range [][]string{
		{"assess"},
		{"apply", "--package", "syswarden-base", "--source-bundle", "/bundle", "--source-version", "v6.0.0"},
		{"assess", "--package", "other", "--source-bundle", "/bundle", "--source-version", "v6.0.0"},
		{"assess", "--package", "syswarden-base", "--source-bundle", "/bundle", "--source-version", "v6.0.0", "--approve", strings.Repeat("a", 64)},
		{"apply", "--package", "syswarden-base", "--source-bundle", "/bundle", "--source-version", "v6.0.0", "--approve", "bad"},
		{"assess", "--package", "syswarden-base", "--source-bundle", "/bundle", "--source-version", "v6.0.0", "--config", "/other"},
	} {
		t.Run(strings.Join(values, " "), func(t *testing.T) {
			called := false
			command, _, _ := newAPKRemovalPreparationCommand(func(context.Context, system.APKRemovalPreparationRequest) error { called = true; return nil })
			command.PersistentFlags().String("config", "", "test selector")
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs(values)
			if err := command.Execute(); err == nil || called {
				t.Fatalf("invalid selection reached preparation: called=%v err=%v", called, err)
			}
		})
	}
}

func TestAPKPreparationCommandCarriesExplicitApprovalWithoutClaimingSuccess(t *testing.T) {
	for _, operation := range []string{"assess", "apply"} {
		for _, name := range []string{"syswarden", "syswarden-base"} {
			t.Run(operation+"/"+name, func(t *testing.T) {
				sentinel := errors.New("actual preparation refused")
				var actual system.APKRemovalPreparationRequest
				command, _, _ := newAPKRemovalPreparationCommand(func(_ context.Context, r system.APKRemovalPreparationRequest) error { actual = r; return sentinel })
				args := []string{operation, "--package", name, "--source-bundle", "/protected/bundle", "--source-version", "v6.0.0"}
				approval := ""
				if operation == "apply" {
					approval = strings.Repeat("b", 64)
					args = append(args, "--approve", approval)
				}
				command.SetOut(io.Discard)
				command.SetErr(io.Discard)
				command.SetArgs(args)
				if err := command.Execute(); !errors.Is(err, sentinel) {
					t.Fatalf("preparation refusal lost: %v", err)
				}
				want := system.APKRemovalPreparationRequest{Operation: operation, PackageName: name, SourceBundle: "/protected/bundle", SourceVersion: "v6.0.0", Approval: approval}
				if actual != want {
					t.Fatalf("invocation differs: %#v", actual)
				}
			})
		}
	}
}

func TestAPKPreparationHostBypassUsesOnlyRegisteredObjects(t *testing.T) {
	if !apkRemovalPreparationCommand(registeredAPKRemovalAssess) || !apkRemovalPreparationCommand(registeredAPKRemovalApply) {
		t.Fatal("registered preparation entry is missing")
	}
	for _, command := range []*cobra.Command{nil, {Use: "assess"}, {Use: "apply"}, {Use: "prepare-apk-removal"}} {
		if apkRemovalPreparationCommand(command) {
			t.Fatal("a named copy acquired preparation command handling")
		}
	}
}
