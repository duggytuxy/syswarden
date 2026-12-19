//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFirstInstallResultCustody(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, change := range []string{"in flight", "final intent", "final outcome", "final directory"} {
			t.Run(family+"/"+change, func(t *testing.T) {
				f := newFirstInstall(t, family)
				changed := false
				alter := func(name string) error {
					changed = true
					return os.WriteFile(filepath.Join(f.dir, name), []byte("different private record"), 0600)
				}
				if change == "in flight" {
					f.apply = func() error {
						f.host.Version, f.host.ConfigPresent = nativeVersion, true
						return alter(intentName)
					}
				} else {
					f.engine.guard = func(context.Context) error {
						if _, err := os.Lstat(filepath.Join(f.dir, outcomeName)); err != nil || changed {
							return nil
						}
						switch change {
						case "final intent":
							return alter(intentName)
						case "final outcome":
							return alter(outcomeName)
						default:
							f.activeDir = t.TempDir()
							changed = true
							return nil
						}
					}
				}
				text, err := f.attempt(t.Context(), f.token)
				if !changed || !errors.Is(err, errPending) || strings.Contains(text, " installed.") || !slices.Equal(f.calls, []string{"check", "apply"}) {
					t.Fatal("unverified result", err)
				}
				if change == "in flight" {
					if _, err := os.Lstat(filepath.Join(f.dir, outcomeName)); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("published outcome for changed intent")
					}
				}
				f.activeDir = f.dir
				if _, err := f.attempt(t.Context(), ""); (change != "final directory" && !errors.Is(err, errPending)) || (change == "final directory" && err != nil) || len(f.calls) != 2 {
					t.Fatal("wrong recovery decision or extra dispatch", err)
				}
			})
		}
	}
}
