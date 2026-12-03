//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

type sshConsumedPolicy struct{ Build, Inputs, Environment, Configuration string }

func validSSHConsumptionObservation(schema int, purpose, build, inputs, environment, configuration string) bool {
	if schema == 1 {
		return purpose == sshActivationObservationPurpose && build == "" && inputs == "" && environment == "" && configuration == ""
	}
	if schema != 2 || purpose != sshConsumedActivationObservationPurpose || build != digestBytes(sshQualifiedDebian13Manifest) {
		return false
	}
	for _, value := range []string{inputs, environment, configuration} {
		if !lowerDigest.MatchString(value) {
			return false
		}
	}
	return true
}

// The supported source contract excludes authentication extensions which can
// load additional unqualified code. Preserve such administrator configuration by
// refusing before publication, never by rewriting it to fit this subset.
func qualifySSHConsumedPolicy(inventory inventorySnapshot, values sshEffective) error {
	required := map[string]string{
		"usepam": "no", "usedns": "no", "gssapiauthentication": "no", "gssapikeyexchange": "no", "kerberosauthentication": "no",
		"hostbasedauthentication": "no", "authorizedkeyscommand": "none", "authorizedprincipalscommand": "none",
		"hostkeyagent": "none", "securitykeyprovider": "internal",
		"sshdsessionpath": "/usr/lib/openssh/sshd-session", "sshdauthpath": "/usr/lib/openssh/sshd-auth",
	}
	for key, want := range required {
		if !reflect.DeepEqual(values[key], []string{want}) {
			return fmt.Errorf("SSH policy directive %s uses inputs outside the qualified stock consumption subset", key)
		}
	}
	// A later Match branch must not silently opt an unprobed context into an
	// external extension. The installed parser still validates the complete graph.
	for _, data := range inventory.files {
		for _, line := range strings.Split(string(data), "\n") {
			key, value := splitDirective(line)
			want, restricted := required[key]
			if !restricted {
				continue
			}
			args, err := arguments(value)
			if err != nil || len(args) != 1 || args[0] != want {
				return fmt.Errorf("SSH configuration branch directive %s uses an unqualified runtime extension", key)
			}
		}
	}
	return nil
}

// Check the exact proposed graph before the publication coordinator can create
// state. Unsupported future values cannot first fail after a partial write.
func qualifySSHCandidate(ctx context.Context, plan migrationPlan, run sshParserRun, guard func() error) error {
	if ctx == nil || run == nil || guard == nil {
		return ErrInventoryUnsafe
	}
	files := map[string][]byte{}
	for name, data := range plan.inventory.files {
		if isSSHConfiguration(name) {
			files[name] = data
		}
	}
	files[MainPath], files[DropInPath] = plan.main, plan.candidate.Bytes()
	image, err := newParserImage(files)
	if err != nil {
		return err
	}
	defer image.Close()
	if err := guard(); err != nil {
		return err
	}
	output, err := run(ctx, image, "effective", "")
	if err != nil {
		return err
	}
	values, err := parseEffective(output)
	if err != nil {
		return err
	}
	return errors.Join(qualifySSHConsumedPolicy(inventorySnapshot{files: files}, values), guard(), ctx.Err())
}
