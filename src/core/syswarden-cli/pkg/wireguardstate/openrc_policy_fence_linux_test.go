//go:build linux

package wireguardstate

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func openRCPolicyFenceFixture(t *testing.T) (string, uint32, uint32, OwnedPolicySnapshot, *os.Root) {
	t.Helper()
	root, uid, gid, _, _ := ownedPolicyFixture(t, true)
	files := legacyTestFiles(t, root)
	if err := files.Mkdir("etc/conf.d", 0700); err != nil {
		t.Fatal(err)
	}
	snapshot, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	return root, uid, gid, snapshot, files
}

func requireOpenRCPolicyFence(t *testing.T, root string, uid, gid uint32) OpenRCPolicyFenceSnapshot {
	t.Helper()
	s, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOpenRCPolicyFenceSurvivesEveryPublicationBoundary(t *testing.T) {
	for _, point := range []string{"intent", "stage", "prepared", "published"} {
		t.Run(point, func(t *testing.T) {
			root, uid, gid, policy, files := openRCPolicyFenceFixture(t)
			original, err := files.ReadFile(strings.TrimPrefix(ServerConfigurationPath, "/"))
			if err != nil {
				t.Fatal(err)
			}
			prior := openRCPolicyFenceFault
			t.Cleanup(func() { openRCPolicyFenceFault = prior })
			interrupted := errors.New("injected durable boundary interruption")
			openRCPolicyFenceFault = func(at string) error {
				if at == point {
					return interrupted
				}
				return nil
			}
			err = BeginOpenRCPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid)
			if err == nil {
				err = ContinueOpenRCPolicyFence(root, requireOpenRCPolicyFence(t, root, uid, gid), uid, gid)
			}
			if !errors.Is(err, interrupted) {
				t.Fatal("durable boundary was not reached", err)
			}
			openRCPolicyFenceFault = prior
			if err := RefusePendingPolicyTransition(root); err == nil {
				t.Fatal("ordinary lifecycle accepted an incomplete service fence")
			}
			s := requireOpenRCPolicyFence(t, root, uid, gid)
			if err := ContinueOpenRCPolicyFence(root, s, uid, gid); err != nil {
				t.Fatal(err)
			}
			s = requireOpenRCPolicyFence(t, root, uid, gid)
			if !s.Published || s.Retired || s.Fence == nil || s.Prepared == nil || s.Stage != nil {
				t.Fatal("fence did not converge", s.State)
			}
			guard, err := files.ReadFile(strings.TrimPrefix(OpenRCPolicyFencePath, "/"))
			if err != nil || string(guard) != OpenRCPolicyFenceContent {
				t.Fatal("wrong published guard", err)
			}
			after, err := files.ReadFile(strings.TrimPrefix(ServerConfigurationPath, "/"))
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("fence publication modified the VPN", err)
			}
			if err := RetireOpenRCPolicyFence(root, s, PolicyTransitionSnapshot{}, uid, gid); err == nil {
				t.Fatal("v1 fence retired without its exact scoped successor")
			}
		})
	}
}

func TestOpenRCPolicyFenceRetirementKeepsExactHistoryAndRequiresCommittedSuccessor(t *testing.T) {
	for _, point := range []string{"retained", "receipt"} {
		t.Run(point, func(t *testing.T) {
			root, uid, gid, policy, _ := openRCPolicyFenceFixture(t)
			if err := BeginOpenRCPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid); err != nil {
				t.Fatal(err)
			}
			if err := ContinueOpenRCPolicyFence(root, requireOpenRCPolicyFence(t, root, uid, gid), uid, gid); err != nil {
				t.Fatal(err)
			}
			published := requireOpenRCPolicyFence(t, root, uid, gid)
			if err := BeginPolicyTransition(root, policy, uid, gid); err != nil {
				t.Fatal(err)
			}
			transition, err := InspectPolicyTransition(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			if err := RetireOpenRCPolicyFence(root, published, transition, uid, gid); err == nil {
				t.Fatal("uncommitted scoped successor released fence")
			}
			if err := ContinuePolicyTransition(root, transition, uid, gid); err != nil {
				t.Fatal(err)
			}
			transition, err = InspectPolicyTransition(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			prior := openRCPolicyFenceFault
			t.Cleanup(func() { openRCPolicyFenceFault = prior })
			interrupted := errors.New("injected retirement interruption")
			openRCPolicyFenceFault = func(at string) error {
				if at == point {
					return interrupted
				}
				return nil
			}
			if err := RetireOpenRCPolicyFence(root, published, transition, uid, gid); !errors.Is(err, interrupted) {
				t.Fatal(err)
			}
			openRCPolicyFenceFault = prior
			if err := RetireOpenRCPolicyFence(root, requireOpenRCPolicyFence(t, root, uid, gid), transition, uid, gid); err != nil {
				t.Fatal(err)
			}
			retired := requireOpenRCPolicyFence(t, root, uid, gid)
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
			again := requireOpenRCPolicyFence(t, root, uid, gid)
			if !sameArtifact(*again.Receipt, *retired.Receipt) {
				t.Fatal("policy finalization rewrote the fence receipt")
			}
		})
	}
}

func TestOpenRCPolicyFenceRejectsAdministratorConfigurationAndReplacement(t *testing.T) {
	for _, kind := range []string{"administrator", "orphan", "changed-source", "changed-stage", "changed-fence"} {
		t.Run(kind, func(t *testing.T) {
			root, uid, gid, policy, files := openRCPolicyFenceFixture(t)
			if kind == "administrator" || kind == "orphan" {
				name := OpenRCPolicyFencePath
				if kind == "orphan" {
					name = OpenRCPolicyFenceStagePath
				}
				if err := files.WriteFile(strings.TrimPrefix(name, "/"), []byte("preserve unrelated entry\n"), 0600); err != nil {
					t.Fatal(err)
				}
				before := observeOwnedPolicyFiles(t, root)
				if err := BeginOpenRCPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid); err == nil {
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
			if err := BeginOpenRCPolicyFence(root, policy, strings.Repeat("a", 64), uid, gid); err != nil {
				t.Fatal(err)
			}
			if kind == "changed-source" {
				if err := files.WriteFile(strings.TrimPrefix(ServerConfigurationPath, "/"), []byte("administrator change\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := ContinueOpenRCPolicyFence(root, requireOpenRCPolicyFence(t, root, uid, gid), uid, gid); err == nil {
					t.Fatal("changed source authorized fence publication")
				}
				return
			}
			if kind == "changed-stage" {
				prior := openRCPolicyFenceFault
				openRCPolicyFenceFault = func(at string) error {
					if at == "prepared" {
						return errors.New("pause")
					}
					return nil
				}
				err := ContinueOpenRCPolicyFence(root, requireOpenRCPolicyFence(t, root, uid, gid), uid, gid)
				openRCPolicyFenceFault = prior
				if err == nil {
					t.Fatal("missing prepared boundary")
				}
			} else if err := ContinueOpenRCPolicyFence(root, requireOpenRCPolicyFence(t, root, uid, gid), uid, gid); err != nil {
				t.Fatal(err)
			}
			name := OpenRCPolicyFencePath
			if kind == "changed-stage" {
				name = OpenRCPolicyFenceStagePath
			}
			rel := strings.TrimPrefix(name, "/")
			if err := files.Rename(rel, rel+".original"); err != nil {
				t.Fatal(err)
			}
			if err := files.WriteFile(rel, []byte(OpenRCPolicyFenceContent), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := InspectOpenRCPolicyFence(root, uid, gid); err == nil {
				t.Fatal("same-content replacement inherited fence authority")
			}
			if _, err := files.Stat(rel + ".original"); err != nil {
				t.Fatal("original evidence disappeared", err)
			}
		})
	}
}

func TestOpenRCPolicyFenceGuardPreservesUnownedInputs(t *testing.T) {
	for _, kind := range []string{"administrator", "orphan", "dangling-link"} {
		t.Run(kind, func(t *testing.T) {
			root, _, _, _, files := openRCPolicyFenceFixture(t)
			name := strings.TrimPrefix(OpenRCPolicyFencePath, "/")
			content := []byte("# Administrator configuration\n")
			if kind != "administrator" {
				name = strings.TrimPrefix(OpenRCPolicyFenceStagePath, "/")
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
