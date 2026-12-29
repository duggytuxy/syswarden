//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalStoppedOriginalRejectsMissingAndCopiedOwners(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var missing *apkRemovalKeeperStoppedLock
	if err := missing.RetainOriginalSnapshot(ctx, nil); err == nil {
		t.Fatal("missing keeper admitted")
	}
	owner := &apkRemovalKeeperStoppedLock{}
	owner.owner = owner
	copied := &apkRemovalKeeperStoppedLock{owner: owner}
	for _, c := range []*apkRemovalKeeperStoppedLock{owner, copied} {
		if err := c.RetainOriginalSnapshot(ctx, &apkRemovalConsumerCustody{}); err == nil {
			t.Fatal("missing consumer custody admitted")
		}
	}
	if owner.originalAttempted || owner.original != nil || owner.closed || owner.failed {
		t.Fatal("rejected copied or missing custody changed original keeper")
	}
}

// Deliberately incomplete objects reach only the one-shot claim's failure
// branch. They cannot pass native stopped-process validation or seal a snapshot.
func TestAPKRemovalStoppedOriginalClaimFailureRetainsOriginalDebt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	source := &apkRemovalLaunchSource{}
	launch := &apkRemovalKeeperSupervisorLaunch{source: source}
	source.launch = launch
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, nativeLockAttempted: true}
	c := &apkRemovalKeeperStoppedLock{launch: launch, sent: true, nativeBound: true}
	c.owner = c
	launch.state.nativeLockOwner = c
	consumers := &apkRemovalConsumerCustody{launch: launch, kept: c, source: source}
	consumers.owner = consumers
	launch.state.consumerOwner = consumers
	if err := c.retainOriginalSnapshot(ctx, consumers); err == nil {
		t.Fatal("incomplete native custody sealed original state")
	}
	retained := c.original
	if !c.originalAttempted || retained == nil || retained.owner != c || retained.snapshot != nil || !c.failed || c.closed {
		t.Fatal("claimed failure did not retain exact original partial owner")
	}
	if err := c.retainOriginalSnapshot(ctx, consumers); err == nil || c.original != retained {
		t.Fatal("claimed snapshot attempt was replaced or retried")
	}
	if err := c.CloseAfterReaping(ctx); err == nil || c.closed || c.original != retained {
		t.Fatal("missing original reaping closed partial snapshot custody")
	}
}

// These exercise protected reads and sealed byte comparisons only. They never
// create a launch, native OFD, consumer owner, origin claim or resume authority.
func apkStoppedOriginalDataFixture(t *testing.T) (context.Context, *os.Root, *apkRemovalStoppedOriginal, []byte, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	t.Cleanup(cancel)
	host := t.TempDir()
	for _, name := range []string{"etc/apk", "lib/apk/db"} {
		if err := os.MkdirAll(filepath.Join(host, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	binding, world, database := apkRemovalSnapshotTestBinding("syswarden-base")
	for name, raw := range map[string][]byte{"etc/apk/world": world, "lib/apk/db/installed": database} {
		if err := writeSystemTestFileAt(host, name, raw, 0644); err != nil {
			t.Fatal(err)
		}
		// Fixture metadata is exact even under the root runner's private umask.
		if err := chmodSystemTestPathAt(host, name, 0644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	o := &apkRemovalStoppedOriginal{binding: binding}
	var readWorld, readDB []byte
	o.world, readWorld, o.database, readDB, err = readAPKRemovalStoppedOriginalState(ctx, root)
	if err != nil || !bytes.Equal(readWorld, world) || !bytes.Equal(readDB, database) {
		t.Fatal("protected source bytes differ", err)
	}
	o.snapshot, o.digest, err = sealAPKRemovalOriginalSnapshot(binding, readWorld, readDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.snapshot.Close() })
	return ctx, root, o, world, database
}

func TestAPKRemovalStoppedOriginalPreservesAdministratorChanges(t *testing.T) {
	for _, kind := range []string{"world-bytes", "database-bytes", "world-replacement", "world-mode", "world-alias"} {
		t.Run(kind, func(t *testing.T) {
			ctx, root, o, world, database := apkStoppedOriginalDataFixture(t)
			if err := o.checkState(ctx, root); err != nil {
				t.Fatal("intact sealed comparison refused", err)
			}
			name := "etc/apk/world"
			changed := append(bytes.Clone(world), []byte("administrator-package\n")...)
			switch kind {
			case "world-bytes":
				if err := root.WriteFile(name, changed, 0600); err != nil {
					t.Fatal(err)
				}
			case "database-bytes":
				name = "lib/apk/db/installed"
				changed = append(bytes.Clone(database), []byte("P:administrator-package\nV:1\nA:x86_64\n\n")...)
				if err := root.WriteFile(name, changed, 0600); err != nil {
					t.Fatal(err)
				}
			case "world-replacement":
				changed = world
				if err := root.WriteFile("etc/apk/replacement", world, 0644); err != nil { // #nosec G306 -- [0644] Match the original APK world mode and bytes to isolate file replacement.
					t.Fatal(err)
				}
				if err := root.Rename("etc/apk/replacement", name); err != nil {
					t.Fatal(err)
				}
			case "world-mode":
				changed = world
				if err := root.Chmod(name, 0600); err != nil {
					t.Fatal(err)
				}
			case "world-alias":
				changed = world
				if err := root.WriteFile("etc/apk/administrator-world", world, 0644); err != nil { // #nosec G306 -- [0644] Match the original world file mode and bytes behind the substituted symlink.
					t.Fatal(err)
				}
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("administrator-world", name); err != nil {
					t.Fatal(err)
				}
			}
			if err := o.checkState(ctx, root); err == nil {
				t.Fatal("changed native state or namespace admitted")
			}
			actual, err := root.ReadFile(name)
			if err != nil || !bytes.Equal(actual, changed) {
				t.Fatal("refusal overwrote administrator bytes", err)
			}
			original, err := readAPKRemovalOriginalSnapshot(o.snapshot, o.digest, o.binding)
			if err != nil || !bytes.Equal(original.World, world) || !bytes.Equal(original.Database, database) {
				t.Fatal("refusal rewrote immutable original", err)
			}
		})
	}
}

func TestAPKRemovalStoppedOriginalUsesStrictExistingV1Contract(t *testing.T) {
	ctx, root, o, world, database := apkStoppedOriginalDataFixture(t)
	if _, err := o.snapshot.WriteAt([]byte("x"), 0); !errors.Is(err, unix.EPERM) {
		t.Fatal("retained snapshot lost actual kernel seals", err)
	}
	plain := []byte(o.binding.Selected.PackageName + "\n")
	if err := root.WriteFile("etc/apk/world", plain, 0600); err != nil {
		t.Fatal(err)
	}
	_, actual, _, db, err := readAPKRemovalStoppedOriginalState(ctx, root)
	if err != nil || !bytes.Equal(actual, plain) || !bytes.Equal(db, database) {
		t.Fatal(err)
	}
	if file, _, err := sealAPKRemovalOriginalSnapshot(o.binding, actual, db); err == nil || file != nil {
		if file != nil {
			_ = file.Close()
		}
		t.Fatal("unsupported plain world entry promoted to v1 original")
	}
	original, err := readAPKRemovalOriginalSnapshot(o.snapshot, o.digest, o.binding)
	if err != nil || !bytes.Equal(original.World, world) {
		t.Fatal("failed plain-world capture changed retained original", err)
	}
}
