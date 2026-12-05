//go:build linux

package system

import (
	"errors"
	"fmt"
	"os"
)

// PreflightStandaloneUninstall prevents removal of package-owned payload while
// the native package database still records the package. Native package hooks
// use prepare-package-removal, which retains their separate verified lifecycle.
func PreflightStandaloneUninstall() error {
	return preflightStandaloneUninstallWith(hostFirewallExecutor(), uninstallAuthorityPathExists)
}

// PreflightUninstall retains native package authority while recognizing the
// exact historical RPM profile that supports a separate runtime preparation.
func PreflightUninstall() error {
	if profile, err := inspectUninstallAuthority(hostFirewallExecutor(), uninstallAuthorityPathExists, attestInstalledRHELPackageOwnedProfile); err != nil || profile {
		return err
	}
	if applicable, err := apkLauncherLifecycleAppliesAt("/"); err != nil || applicable {
		return err
	}
	return preflightPackagedLauncherPaths("/", 0, 0)
}

func uninstallAuthorityPathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func preflightStandaloneUninstallWith(executor firewallManagerExecutor, exists func(string) (bool, error)) error {
	_, err := inspectUninstallAuthority(executor, exists, nil)
	return err
}

func inspectUninstallAuthority(executor firewallManagerExecutor, exists func(string) (bool, error), attestProfile func() (bool, error)) (bool, error) {
	claims, err := inspectNativeProductRegistrations(executor, exists)
	if err != nil {
		return false, fmt.Errorf("cannot establish native package ownership; no direct removal is allowed: %w", err)
	}
	if len(claims) > 1 {
		return false, fmt.Errorf("multiple native package identities or managers register SYSwarden; resolve ownership before removal")
	}
	if len(claims) == 1 {
		if claims[0].manager == "rpm" && claims[0].name == compatibilityNativePackageName && attestProfile != nil {
			present, err := attestProfile()
			if err != nil {
				return false, fmt.Errorf("attest optional RPM runtime removal authority: %w", err)
			}
			if present {
				return true, nil
			}
		}
		return false, fmt.Errorf("SYSwarden is registered with a native package manager; direct uninstall would leave package state inconsistent; %s; this command has not removed product state", claims[0].recovery)
	}
	return false, nil
}
