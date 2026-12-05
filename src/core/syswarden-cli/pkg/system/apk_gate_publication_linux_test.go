//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func apkPublicationFixture(t *testing.T) (*pinnedServiceDirectory, *pinnedServiceDirectory, *apkAnonymousGate, string) {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"parent", "journal"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Join(root, "parent"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeAPKExecutionDirectory(parent) })
	journal, err := openExistingPinnedServiceDirectory(filepath.Join(root, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeAPKExecutionDirectory(journal) })
	digest := apkTransitionDigest([]byte("exact reviewed publication"))
	body, err := apkTransitionGateBytes(digest)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := stageAPKAnonymousGate(t.Context(), parent, "active-hook", body, 0700)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stage.Close() })
	return parent, journal, stage, digest
}

func retainAPKPublicationFixture(t *testing.T, journal *pinnedServiceDirectory, stage *apkAnonymousGate, digest string) string {
	t.Helper()
	intent := apkGatePublicationIntent{Schema: apkGatePublicationSchema, PlanSHA256: digest, ApprovalSHA256: digest, Dispatcher: stage.publication}
	raw, err := apkExecutionJSON(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAPKTransitionBytes(journal, "native-gate-publication.json", raw); err != nil {
		t.Fatal(err)
	}
	return apkTransitionDigest(raw)
}

func TestAPKAnonymousGateRequiresDurableExactInodeIntent(t *testing.T) {
	parent, journal, stage, digest := apkPublicationFixture(t)
	if _, err := parent.root.Lstat("active-hook"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("anonymous staging created a live name", err)
	}
	entries, err := os.ReadDir(parent.file.Name())
	if err != nil || len(entries) != 0 {
		t.Fatal("anonymous stage leaked a temporary entry", err)
	}
	if _, err := stage.Publish(t.Context(), journal, digest); err == nil {
		t.Fatal("publication without durable inode intent succeeded")
	}
	if _, err := parent.root.Lstat("active-hook"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused publication changed target", err)
	}
	intentSHA := retainAPKPublicationFixture(t, journal, stage, digest)
	if _, err := stage.Publish(t.Context(), journal, apkTransitionDigest([]byte("wrong"))); err == nil {
		t.Fatal("wrong intent digest accepted")
	}
	actual, err := stage.Publish(t.Context(), journal, intentSHA)
	if err != nil {
		t.Fatal(err)
	}
	birth, err := apkGateBirthOf(stage.file)
	if err != nil || !matchAPKGatePublication(actual, birth, stage.publication) {
		t.Fatal("published inode differs from durable authority", err)
	}
	if actual.Identity.Inode != stage.publication.Anonymous.Identity.Inode || actual.Identity.Links != 1 {
		t.Fatal("publication replaced the anonymous inode")
	}
	if _, err := stage.Publish(t.Context(), journal, intentSHA); err == nil {
		t.Fatal("the same publication was repeated")
	}
}

func TestAPKAnonymousGateRefusesChangedStageParentAndOccupiedTarget(t *testing.T) {
	for _, name := range []string{"stage-bytes", "stage-mode", "occupied-target", "parent-replacement", "parent-symlink"} {
		t.Run(name, func(t *testing.T) {
			parent, journal, stage, digest := apkPublicationFixture(t)
			intentSHA := retainAPKPublicationFixture(t, journal, stage, digest)
			switch name {
			case "stage-bytes":
				if _, err := stage.file.WriteAt([]byte("!"), 0); err != nil {
					t.Fatal(err)
				}
			case "stage-mode":
				if err := stage.file.Chmod(0600); err != nil {
					t.Fatal(err)
				}
			case "occupied-target":
				if err := os.WriteFile(filepath.Join(parent.file.Name(), "active-hook"), []byte("independent operator gate\n"), 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "parent-replacement", "parent-symlink":
				path := parent.file.Name()
				if err := os.Rename(path, path+".saved"); err != nil {
					t.Fatal(err)
				}
				if name == "parent-replacement" {
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink(path+".saved", path); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := stage.Publish(t.Context(), journal, intentSHA); err == nil {
				t.Fatal("changed gate publication accepted")
			}
			if name == "occupied-target" {
				data, err := os.ReadFile(filepath.Join(parent.file.Name(), "active-hook"))
				if err != nil || string(data) != "independent operator gate\n" {
					t.Fatal("occupied target changed", err)
				}
			}
		})
	}
}

func TestAPKAnonymousGateBirthAndLinkCountBindReusedInodes(t *testing.T) {
	_, journal, stage, digest := apkPublicationFixture(t)
	actual, err := stage.Publish(t.Context(), journal, retainAPKPublicationFixture(t, journal, stage, digest))
	if err != nil {
		t.Fatal(err)
	}
	birth := stage.publication.Birth
	birth.Nanoseconds = (birth.Nanoseconds + 1) % 1e9
	if matchAPKGatePublication(actual, birth, stage.publication) {
		t.Fatal("different inode birth admitted")
	}
	actual.Identity.Links = 2
	if matchAPKGatePublication(actual, stage.publication.Birth, stage.publication) {
		t.Fatal("extra link admitted")
	}
}
