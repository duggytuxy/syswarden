//go:build linux

package wireguardstate

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func systemdPolicyFenceFixture(t *testing.T) (string, uint32, uint32, OwnedPolicySnapshot, *os.Root) {
	t.Helper()
	root, uid, gid, _, _ := ownedPolicyFixture(t, false)
	files := legacyTestFiles(t, root)
	if err := files.MkdirAll("etc/systemd/system", 0700); err != nil {
		t.Fatal(err)
	}
	snapshot, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	return root, uid, gid, snapshot, files
}

func requireSystemdPolicyFence(t *testing.T, root string, uid, gid uint32) SystemdPolicyFenceSnapshot {
	t.Helper()
	s, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSystemdPolicyFenceSurvivesEveryPublicationBoundary(t *testing.T) {
	for _, point := range []string{"intent", "stage", "prepared", "published"} {
		t.Run(point, func(t *testing.T) {
			root, uid, gid, policy, files := systemdPolicyFenceFixture(t)
			original, err := files.ReadFile(strings.TrimPrefix(ServerConfigurationPath, "/"))
			if err != nil {
				t.Fatal(err)
			}
			prior := systemdPolicyFenceFault
			t.Cleanup(func() { systemdPolicyFenceFault = prior })
			interrupted := errors.New("injected durable boundary interruption")
			systemdPolicyFenceFault = func(at string) error {
				if at == point {
					return interrupted
				}
				return nil
			}
			err = BeginSystemdPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid)
			if err == nil {
				err = ContinueSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), uid, gid)
			}
			if !errors.Is(err, interrupted) {
				t.Fatal("durable boundary was not reached", err)
			}
			systemdPolicyFenceFault = prior
			if err := RefusePendingPolicyTransition(root); err == nil {
				t.Fatal("ordinary lifecycle accepted an incomplete service fence")
			}
			s := requireSystemdPolicyFence(t, root, uid, gid)
			if err := ContinueSystemdPolicyFence(root, s, uid, gid); err != nil {
				t.Fatal(err)
			}
			s = requireSystemdPolicyFence(t, root, uid, gid)
			if !s.Published || s.Retired || s.Fence == nil || s.Prepared == nil || s.Stage != nil {
				t.Fatal("fence did not converge", s.State)
			}
			guard, err := files.ReadFile(strings.TrimPrefix(SystemdPolicyFencePath, "/"))
			if err != nil || string(guard) != SystemdPolicyFenceContent {
				t.Fatal("wrong published guard", err)
			}
			after, err := files.ReadFile(strings.TrimPrefix(ServerConfigurationPath, "/"))
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("fence publication modified the VPN", err)
			}
			if err := RetireSystemdPolicyFence(root, s, PolicyTransitionSnapshot{}, uid, gid); err == nil {
				t.Fatal("v1 fence retired without its exact scoped successor")
			}
		})
	}
}

func TestSystemdPolicyFenceRetirementKeepsExactHistoryAndRequiresCommittedSuccessor(t *testing.T) {
	for _, point := range []string{"retained", "receipt"} {
		t.Run(point, func(t *testing.T) {
			root, uid, gid, policy, _ := systemdPolicyFenceFixture(t)
			if err := BeginSystemdPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid); err != nil {
				t.Fatal(err)
			}
			if err := ContinueSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), uid, gid); err != nil {
				t.Fatal(err)
			}
			published := requireSystemdPolicyFence(t, root, uid, gid)
			if err := BeginPolicyTransition(root, policy, uid, gid); err != nil {
				t.Fatal(err)
			}
			transition, err := InspectPolicyTransition(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			if err := RetireSystemdPolicyFence(root, published, transition, uid, gid); err == nil {
				t.Fatal("uncommitted scoped successor released fence")
			}
			if err := ContinuePolicyTransition(root, transition, uid, gid); err != nil {
				t.Fatal(err)
			}
			transition, err = InspectPolicyTransition(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			prior := systemdPolicyFenceFault
			t.Cleanup(func() { systemdPolicyFenceFault = prior })
			interrupted := errors.New("injected retirement interruption")
			systemdPolicyFenceFault = func(at string) error {
				if at == point {
					return interrupted
				}
				return nil
			}
			if err := RetireSystemdPolicyFence(root, published, transition, uid, gid); !errors.Is(err, interrupted) {
				t.Fatal(err)
			}
			systemdPolicyFenceFault = prior
			if err := RetireSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), transition, uid, gid); err != nil {
				t.Fatal(err)
			}
			retired := requireSystemdPolicyFence(t, root, uid, gid)
			if !retired.Retired || retired.Published || retired.Fence != nil || retired.Prepared != nil || retired.Receipt == nil || retired.Retained == nil {
				t.Fatal("retirement did not converge")
			}
			if !sameArtifact(*retired.Intent, *published.Intent) || !policySameAt(retired.Retained, *published.Fence) || !policySameAt(retired.Receipt, *published.Prepared) {
				t.Fatal("retirement replaced immutable evidence")
			}
			if err := RefusePendingPolicyTransition(root); err == nil {
				t.Fatal("retired fence released ordinary lifecycle before policy finalization")
			}
			if err := FinalizePolicyTransition(root, transition, uid, gid); err != nil {
				t.Fatal(err)
			}
			if err := RefusePendingPolicyTransition(root); err != nil {
				t.Fatal("completed matching lineage remained blocked", err)
			}
			again := requireSystemdPolicyFence(t, root, uid, gid)
			if !sameArtifact(*again.Receipt, *retired.Receipt) {
				t.Fatal("policy finalization rewrote the fence receipt")
			}
		})
	}
}

func TestSystemdPolicyFenceRejectsAdministratorConfigurationAndReplacement(t *testing.T) {
	for _, kind := range []string{"administrator", "orphan", "changed-source", "changed-stage", "changed-fence"} {
		t.Run(kind, func(t *testing.T) {
			root, uid, gid, policy, files := systemdPolicyFenceFixture(t)
			if kind == "administrator" || kind == "orphan" {
				name := SystemdPolicyFencePath
				if kind == "orphan" {
					name = SystemdPolicyFenceStagePath
				}
				if err := files.WriteFile(strings.TrimPrefix(name, "/"), []byte("preserve unrelated entry\n"), 0600); err != nil {
					t.Fatal(err)
				}
				before := observeOwnedPolicyFiles(t, root)
				if err := BeginSystemdPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid); err == nil {
					t.Fatal("unowned configuration was adopted")
				}
				after := observeOwnedPolicyFiles(t, root)
				if len(before) != len(after) {
					t.Fatal("refusal created product state")
				}
				for path, want := range before {
					got := after[path]
					if !bytes.Equal(want.Content, got.Content) || want.Inode != got.Inode {
						t.Fatal("refusal changed existing data", path)
					}
				}
				return
			}
			if err := BeginSystemdPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid); err != nil {
				t.Fatal(err)
			}
			if kind == "changed-source" {
				if err := files.WriteFile(strings.TrimPrefix(ServerConfigurationPath, "/"), []byte("administrator change\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := ContinueSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), uid, gid); err == nil {
					t.Fatal("changed source authorized fence publication")
				}
				return
			}
			if kind == "changed-stage" {
				prior := systemdPolicyFenceFault
				systemdPolicyFenceFault = func(at string) error {
					if at == "prepared" {
						return errors.New("pause")
					}
					return nil
				}
				err := ContinueSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), uid, gid)
				systemdPolicyFenceFault = prior
				if err == nil {
					t.Fatal("missing prepared boundary")
				}
			} else if err := ContinueSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), uid, gid); err != nil {
				t.Fatal(err)
			}
			name := SystemdPolicyFencePath
			if kind == "changed-stage" {
				name = SystemdPolicyFenceStagePath
			}
			rel := strings.TrimPrefix(name, "/")
			if err := files.Rename(rel, rel+".original"); err != nil {
				t.Fatal(err)
			}
			if err := files.WriteFile(rel, []byte(SystemdPolicyFenceContent), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := InspectSystemdPolicyFence(root, uid, gid); err == nil {
				t.Fatal("same-content replacement inherited fence authority")
			}
			if _, err := files.Stat(rel + ".original"); err != nil {
				t.Fatal("original evidence disappeared", err)
			}
		})
	}
}

func TestSystemdPolicyFenceGuardPreservesUnownedInputs(t *testing.T) {
	for _, kind := range []string{"administrator", "orphan", "dangling-link"} {
		t.Run(kind, func(t *testing.T) {
			root, _, _, _, files := systemdPolicyFenceFixture(t)
			name := strings.TrimPrefix(SystemdPolicyFencePath, "/")
			content := []byte("# Administrator configuration\n")
			if kind != "administrator" {
				name = strings.TrimPrefix(SystemdPolicyFenceStagePath, "/")
			}
			if kind == "dangling-link" {
				if err := files.Symlink("absent-private-target", name); err != nil {
					t.Fatal(err)
				}
			} else if err := files.WriteFile(name, content, 0600); err != nil {
				t.Fatal(err)
			}
			err := RefusePendingPolicyTransition(root)
			if (err != nil) != (kind != "administrator") {
				t.Fatal("wrong lifecycle classification", err)
			}
			if kind == "dangling-link" {
				target, err := files.Readlink(name)
				if err != nil || target != "absent-private-target" {
					t.Fatal("ambiguous link changed", err)
				}
			} else if got, err := files.ReadFile(name); err != nil || !bytes.Equal(got, content) {
				t.Fatal("unowned input changed", err)
			}
		})
	}
}
