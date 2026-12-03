package cmd

import (
	"context"
	"errors"
	"testing"
)

func TestConfigurationActivationNeverInstallsPackages(t *testing.T) {
	oldInstall, oldAttest := installDependenciesForInstall, attestBaseDependenciesForActivation
	t.Cleanup(func() { installDependenciesForInstall, attestBaseDependenciesForActivation = oldInstall, oldAttest })
	installDependenciesForInstall = func() error { t.Fatal("TOML activation reached a package transaction"); return nil }
	refusal := errors.New("missing prerequisite")
	calls := 0
	attestBaseDependenciesForActivation = func(ctx context.Context) error {
		calls++
		if ctx == nil {
			t.Fatal("missing activation context")
		}
		return refusal
	}
	original := configActivateCmd.Context()
	configActivateCmd.SetContext(t.Context())
	t.Cleanup(func() { configActivateCmd.SetContext(original) })
	if err := prepareDependenciesForInstall(configActivateCmd); !errors.Is(err, refusal) || calls != 1 {
		t.Fatal("prerequisite refusal was not preserved", err)
	}
	attestBaseDependenciesForActivation = func(context.Context) error {
		t.Fatal("manual installation bypassed its explicit base installer")
		return nil
	}
	installDependenciesForInstall = func() error { calls++; return nil }
	if err := prepareDependenciesForInstall(installCmd); err != nil || calls != 2 {
		t.Fatal("manual installation boundary changed", err)
	}
}
