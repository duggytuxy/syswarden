//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUnregisteredLauncherUnpublishedPreparationCanResumeOnlyWithoutEffects(t *testing.T) {
	for _, mutation := range []string{"empty-root", "empty-generation", "changed-alias", "partial-plan", "retained-alias", "unknown-entry", "pointer-only", "pointer-with-empty-generation", "other-generation"} {
		t.Run(mutation, func(t *testing.T) {
			host, root, expected := unregisteredLauncherFixture(t, true)
			o, err := openUnregisteredLauncherObservation(t.Context(), host, expected)
			if err != nil {
				t.Fatal(err)
			}
			original := o.plan
			digest, err := UnregisteredLauncherRetirementPlanSHA256(original)
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Close(); err != nil {
				t.Fatal(err)
			}
			if err := root.Mkdir(unregisteredLauncherRoot, 0700); err != nil {
				t.Fatal(err)
			}
			generation := unregisteredLauncherRoot + "/" + digest
			if mutation != "empty-root" && mutation != "pointer-only" {
				if err := root.Mkdir(generation, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch mutation {
			case "changed-alias":
				if err := root.Rename(apkLauncherPaths[0], "usr/local/bin/original-alias"); err != nil {
					t.Fatal(err)
				}
				err = root.Symlink(apkLauncherTargets[0], apkLauncherPaths[0])
			case "partial-plan":
				err = root.WriteFile(generation+"/plan.json", []byte("{"), 0600)
			case "retained-alias":
				err = root.Rename(apkLauncherPaths[0], generation+"/alias-0")
			case "unknown-entry":
				err = root.WriteFile(generation+"/unknown", []byte("retain\n"), 0600)
			case "pointer-only", "pointer-with-empty-generation":
				err = root.WriteFile(unregisteredLauncherRoot+"/current", []byte(digest+"\n"), 0600)
			case "other-generation":
				err = root.Mkdir(unregisteredLauncherRoot+"/"+strings.Repeat("e", 64), 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := captureAPKLauncherCustodyAt(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			o, err = openUnregisteredLauncherObservation(t.Context(), host, expected)
			if err != nil {
				t.Fatal(err)
			}
			plan, inspectErr := inspectOriginalUnregisteredLauncherPlan(o)
			if err := o.Close(); err != nil {
				t.Fatal(err)
			}
			accepted := mutation == "empty-root" || mutation == "empty-generation"
			if (inspectErr == nil) != accepted {
				t.Errorf("read-only preparation recovery: %v", inspectErr)
			}
			if inspectErr == nil && !reflect.DeepEqual(plan, original) {
				t.Error("inspection changed the approved inventory")
			}
			if _, err := root.Stat(generation + "/plan.json"); mutation != "partial-plan" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("inspection published a plan", err)
			}
			prepareCalls := 0
			_, applyErr := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected,
				func() error { prepareCalls++; return nil }, func() error { return nil }, unix.Renameat2)
			if (applyErr == nil) != accepted {
				t.Fatalf("unpublished preparation admission: %v", applyErr)
			}
			if accepted {
				if prepareCalls != 1 {
					t.Fatal("missing independent runtime preparation")
				}
				if err := attestUnregisteredLauncherRetirementAt(t.Context(), host, expected); err != nil {
					t.Fatal(err)
				}
			} else {
				if prepareCalls != 0 {
					t.Fatal("ambiguous preparation reached runtime effects")
				}
				after, err := captureAPKLauncherCustodyAt(t.Context(), host)
				if err != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("refusal changed live aliases", err)
				}
				if _, err := os.Stat(filepath.Join(host, generation, "terminal.json")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refusal sealed completion", err)
				}
			}
		})
	}
}
