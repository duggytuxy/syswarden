package system

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// Explicit TOML activation is not a package-manager operation. Native packages
// already declare base prerequisites; missing tools require a separate operator
// installation. Optional modules retain their independent selection checks.
func AttestBaseDependenciesForActivation(ctx context.Context) error {
	return attestBaseActivationDependencies(ctx, IsAlpine(), exec.LookPath, func(path string) error {
		return validateOfflineQualificationDependency(path, 0)
	})
}

func attestBaseActivationDependencies(ctx context.Context, alpine bool, look func(string) (string, error), validate func(string) error) error {
	if ctx == nil || look == nil || validate == nil {
		return errors.New("base activation prerequisite inspection is unavailable")
	}
	names := []string{"curl", "jq", "nft", "ps", "wget", "crontab"}
	if alpine {
		names = append(names, "rc-service", "rc-update", "openrc", "gpasswd")
	} else {
		names = append(names, "systemctl")
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		path, err := look(name)
		if err != nil {
			return fmt.Errorf("base activation prerequisite %s is missing; install it explicitly before retrying: %w", name, err)
		}
		if err := validate(path); err != nil {
			return fmt.Errorf("base activation prerequisite %s is not trusted: %w", name, err)
		}
	}
	return ctx.Err()
}
