package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"testing"
)

func TestActivationOnlyInspectsBasePrerequisites(t *testing.T) {
	for _, alpine := range []bool{false, true} {
		for _, failure := range []string{"none", "missing", "unsafe", "cancel"} {
			t.Run(map[bool]string{false: "systemd", true: "openrc"}[alpine]+"/"+failure, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var names, validated []string
				look := func(name string) (string, error) {
					names = append(names, name)
					if failure == "missing" && name == "jq" {
						return "", exec.ErrNotFound
					}
					return "/usr/bin/" + name, nil
				}
				validate := func(path string) error {
					validated = append(validated, path)
					if failure == "unsafe" && path == "/usr/bin/jq" {
						return os.ErrPermission
					}
					if failure == "cancel" {
						cancel()
					}
					return nil
				}
				err := attestBaseActivationDependencies(ctx, alpine, look, validate)
				if failure == "none" {
					expected := []string{"curl", "jq", "nft", "ps", "wget", "crontab"}
					if alpine {
						expected = append(expected, "rc-service", "rc-update", "openrc", "gpasswd")
					} else {
						expected = append(expected, "systemctl")
					}
					if err != nil || !reflect.DeepEqual(names, expected) || len(validated) != len(expected) {
						t.Fatal("base selection changed", err, names)
					}
				} else {
					if err == nil || len(names) > 2 {
						t.Fatal("failed prerequisite did not stop read-only admission", err)
					}
					if failure == "cancel" && !errors.Is(err, context.Canceled) {
						t.Fatal("cancellation lost", err)
					}
				}
			})
		}
	}
}
