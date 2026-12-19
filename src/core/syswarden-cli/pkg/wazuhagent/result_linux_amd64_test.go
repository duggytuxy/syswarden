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

func TestFirstInstallGuardReopensStageAfterAuthorization(t *testing.T) {
	root := fixtureRoot(t, t.TempDir())
	if err := root.Mkdir("stage", 0700); err != nil {
		t.Fatal(err)
	}
	reopen := func() (*os.File, error) { return root.Open("stage") }
	dir, err := reopen()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	raw := []byte("reviewed request")
	intent, err := retain(dir, intentName, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = intent.file.Close() }()
	if !dispatchStageCurrent(dir, intent, raw, reopen) {
		t.Fatal("unchanged stage rejected")
	}
	if err := root.Rename("stage", "detached"); err != nil {
		t.Fatal(err)
	}
	if dispatchStageCurrent(dir, intent, raw, reopen) {
		t.Fatal("missing stage accepted")
	}
	if err := root.Mkdir("stage", 0700); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("stage/"+intentName, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if !intent.matches(dir, raw) || recorded(dir, outcomeName) {
		t.Fatal("the detached records must still pass their local checks")
	}
	if dispatchStageCurrent(dir, intent, raw, reopen) {
		t.Fatal("replacement stage with identical request accepted")
	}
	if err := root.Rename("stage", "replacement"); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("detached", "stage"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("stage/"+outcomeName, []byte("other result"), 0600); err != nil {
		t.Fatal(err)
	}
	if dispatchStageCurrent(dir, intent, raw, reopen) {
		t.Fatal("concurrent result accepted")
	}
}

func TestFirstInstallRejectsIdenticalRecordSubstitution(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, change := range []string{"before dispatch", "in flight", "final intent", "final outcome"} {
			t.Run(family+"/"+change, func(t *testing.T) {
				f := newFirstInstall(t, family)
				root := fixtureRoot(t, f.dir)
				changed := false
				replace := func(name string) {
					t.Helper()
					raw, err := root.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					if err := root.WriteFile("copy", raw, 0600); err != nil {
						t.Fatal(err)
					}
					if err := root.Rename("copy", name); err != nil {
						t.Fatal(err)
					}
					changed = true
				}
				if change == "in flight" {
					f.apply = func() error {
						f.host.Version, f.host.ConfigPresent = nativeVersion, true
						replace(intentName)
						return nil
					}
				} else {
					f.engine.guard = func(context.Context) error {
						trigger, name := outcomeName, intentName
						if change == "before dispatch" {
							trigger = intentName
						} else if change == "final outcome" {
							name = outcomeName
						}
						if _, err := root.Lstat(trigger); err == nil && !changed {
							replace(name)
						}
						return nil
					}
				}
				text, err := f.attempt(t.Context(), f.token)
				calls := []string{"check", "apply"}
				if change == "before dispatch" {
					calls = []string{"check"}
				}
				if !changed || !errors.Is(err, errPending) || strings.Contains(text, " installed.") || !slices.Equal(f.calls, calls) {
					t.Fatal("substituted recovery record authorized dispatch or confirmation", err)
				}
				if change == "before dispatch" || change == "in flight" {
					f.assertFiles(intentName)
				} else {
					f.assertFiles(intentName, outcomeName)
				}
			})
		}
	}
}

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
