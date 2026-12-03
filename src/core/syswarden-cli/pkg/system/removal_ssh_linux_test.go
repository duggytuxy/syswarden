//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type sshRemovalLeaseFixture struct {
	events *[]string
	failAt int
	checks int
	closed bool
}

func (l *sshRemovalLeaseFixture) Revalidate() error {
	l.checks++
	*l.events = append(*l.events, "lease-check")
	if l.checks == l.failAt {
		return errors.New("synthetic lease identity loss")
	}
	return nil
}
func (l *sshRemovalLeaseFixture) Close() error {
	l.closed = true
	*l.events = append(*l.events, "close")
	return nil
}

func TestSSHRemovalLifecycleGuardsEligibilityAndTombstonePublication(t *testing.T) {
	for _, scenario := range []string{"valid", "busy", "incomplete-ssh", "lost-lease", "publication-failure", "closing-lease-loss"} {
		t.Run(scenario, func(t *testing.T) {
			var events []string
			lease := &sshRemovalLeaseFixture{events: &events}
			if scenario == "lost-lease" {
				lease.failAt = 1
			}
			if scenario == "closing-lease-loss" {
				lease.failAt = 3
			}
			acquire := func() (sshRemovalLifecycle, error) {
				events = append(events, "acquire")
				if scenario == "busy" {
					return nil, errors.New("synthetic busy")
				}
				return lease, nil
			}
			inspect := func() error {
				events = append(events, "preflight")
				if scenario == "incomplete-ssh" {
					return errors.New("independent restoration required")
				}
				return nil
			}
			publish := func() error {
				events = append(events, "publish")
				if scenario == "publication-failure" {
					return errors.New("synthetic sync failure")
				}
				return nil
			}
			err := beginRemovalWithSSHLifecycle(acquire, func() error { return nil }, inspect, publish)
			if (err == nil) != (scenario == "valid") {
				t.Fatal(events, err)
			}
			published := false
			for _, event := range events {
				if event == "publish" {
					published = true
				}
			}
			expected := scenario == "valid" || scenario == "publication-failure" || scenario == "closing-lease-loss"
			if published != expected || scenario != "busy" && !lease.closed {
				t.Fatal(events)
			}
			if scenario == "valid" && !reflect.DeepEqual(events, []string{"acquire", "preflight", "lease-check", "publish", "lease-check", "lease-check", "close"}) {
				t.Fatal(events)
			}
		})
	}
}

func TestSSHOperatorDeclarationAndEnrollmentSurviveEachRemovalReadiness(t *testing.T) {
	// The final shared inventory consumer is exercised separately for the three
	// entrypoint purposes. These fixture checks do not claim native execution.
	for _, purpose := range []string{"uninstall", "remove", "purge"} {
		t.Run(purpose, func(t *testing.T) {
			for _, scenario := range []string{"valid", "mode", "hardlink", "symlink", "unknown"} {
				t.Run(scenario, func(t *testing.T) {
					root := t.TempDir()
					bindings := map[string]os.FileInfo{}
					for _, name := range []string{"ssh-policy.json", "ssh-access-controller-v1.json", "ssh-restoration-access-controller-v1.json"} {
						p := filepath.Join(root, name)
						if err := os.WriteFile(p, []byte("administrator intent or public enrollment"), 0600); err != nil {
							t.Fatal(err)
						}
						info, err := os.Stat(p)
						if err != nil {
							t.Fatal(err)
						}
						bindings[name] = info
					}
					target := filepath.Join(root, "ssh-policy.json")
					switch scenario {
					case "mode":
						if err := os.Chmod(target, 0640); err != nil { // #nosec G302 -- Deliberately unsafe private-fixture enrollment mode; removal must preserve it and refuse completion.
							t.Fatal(err)
						}
					case "hardlink":
						if err := os.Link(target, filepath.Join(t.TempDir(), "alias")); err != nil {
							t.Fatal(err)
						}
					case "symlink":
						outside := filepath.Join(t.TempDir(), "original")
						if err := os.Rename(target, outside); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(outside, target); err != nil {
							t.Fatal(err)
						}
					case "unknown":
						if err := os.WriteFile(filepath.Join(root, "ssh-other.json"), []byte("preserve"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					err := finalizeRetainedOperatorConfigurationAt(root, systemTestUID(t), systemTestGID(t), nil)
					if (err == nil) != (scenario == "valid") {
						t.Fatal(err)
					}
					for name, before := range bindings {
						after, err := os.Stat(filepath.Join(root, name))
						if err != nil || !os.SameFile(before, after) {
							t.Fatal("operator artifact removed or replaced", name, err)
						}
					}
				})
			}
		})
	}
}
