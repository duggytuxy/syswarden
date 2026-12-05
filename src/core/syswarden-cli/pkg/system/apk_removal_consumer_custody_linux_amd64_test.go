//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestAPKRemovalConsumerCustodyRejectsUnissuedOwners(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, launch := range []*apkRemovalKeeperSupervisorLaunch{nil, {}, {state: &apkRemovalKeeperSupervisorLaunchState{}}} {
		owner, err := holdAPKRemovalConsumerCustody(ctx, launch, &apkRemovalKeeperStoppedLock{})
		if owner != nil || err == nil {
			t.Fatal("unissued owner acquired consumer custody", err)
		}
	}
	for _, source := range []*apkRemovalLaunchSource{nil, {}, {state: &apkRemovalLaunchSourceState{}}} {
		if _, err := observeAPKRemovalSourceConsumerImages(ctx, source); err == nil {
			t.Fatal("unissued signed source supplied installed image authority")
		}
	}
	fabricated := &apkRemovalConsumerCustody{launch: &apkRemovalKeeperSupervisorLaunch{state: &apkRemovalKeeperSupervisorLaunchState{}}}
	if fabricated.CloseAfterReaping(ctx) == nil || fabricated.Closed() || fabricated.Revalidate(ctx) == nil {
		t.Fatal("fabricated consumer custody claimed original lifetime")
	}
}

func TestAPKRemovalConsumerImageObservationBindsExactSignedBytesWithoutEffects(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	member := apkTransitionMember{Stream: "apk-data", Path: qualificationPackageCLIPath, Mode: 0750, Size: original.Identity.Size, SHA256: original.SHA256}
	actual, err := observeAPKRemovalConsumerImageAt(host, member, systemTestUID(t), systemTestGID(t), false)
	if err != nil || actual != original {
		t.Fatal("exact original image did not match signed source", err)
	}
	if after := apkRemovalConsumerFixtureImage(t, host, path); after != original {
		t.Fatal("image observation changed bytes or metadata")
	}
	for _, mutate := range []func(*apkTransitionMember){
		func(m *apkTransitionMember) { m.SHA256 = apkTransitionDigest([]byte("other signed image")) },
		func(m *apkTransitionMember) { m.Size++ },
		func(m *apkTransitionMember) { m.Mode = 0755 },
		func(m *apkTransitionMember) { m.Path = "opt/syswarden/bin/administrator" },
		func(m *apkTransitionMember) { m.Stream = "apk-control" },
		func(m *apkTransitionMember) { m.Directory = true },
	} {
		changed := member
		mutate(&changed)
		if _, err := observeAPKRemovalConsumerImageAt(host, changed, systemTestUID(t), systemTestGID(t), false); err == nil {
			t.Fatal("substituted signed member accepted", changed)
		}
	}
	if after := apkRemovalConsumerFixtureImage(t, host, path); !reflect.DeepEqual(after, original) {
		t.Fatal("refused observations changed source")
	}
}

func TestAPKRemovalConsumerImageRejectsAliasesAndForeignMetadata(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "mode", "bytes", "parent-symlink", "parent-writable", "absent-cli"} {
		t.Run(kind, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			member := apkTransitionMember{Stream: "apk-data", Path: qualificationPackageCLIPath, Mode: 0750, Size: original.Identity.Size, SHA256: original.SHA256}
			var err error
			switch kind {
			case "symlink":
				if err = os.Rename(path, path+".original"); err == nil {
					err = os.Symlink(filepath.Base(path)+".original", path)
				}
			case "hardlink":
				err = os.Link(path, path+".alias")
			case "mode":
				err = chmodSystemTestPathAt(host, systemFixtureRelative(t, host, path), 0755)
			case "bytes":
				err = writeSystemTestFileAt(host, systemFixtureRelative(t, host, path), []byte("administrator replacement\n"), 0750)
			case "parent-symlink":
				parent := filepath.Dir(path)
				if err = os.Rename(parent, parent+".original"); err == nil {
					err = os.Symlink("bin.original", parent)
				}
			case "parent-writable":
				err = chmodSystemTestPathAt(host, systemFixtureRelative(t, host, filepath.Dir(path)), 0777)
			case "absent-cli":
				err = os.Remove(path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := observeAPKRemovalConsumerImageAt(host, member, systemTestUID(t), systemTestGID(t), false); err == nil {
				t.Fatal("unsafe original image admitted")
			}
		})
	}
}

func TestAPKRemovalConsumerImageOptionalAbsenceDoesNotCreateCompanion(t *testing.T) {
	host, _, original := historicalExecutableFixture(t)
	for _, name := range []string{"opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		member := apkTransitionMember{Stream: "apk-data", Path: name, Mode: 0750, Size: original.Identity.Size, SHA256: original.SHA256}
		observed, err := observeAPKRemovalConsumerImageAt(host, member, systemTestUID(t), systemTestGID(t), true)
		if err != nil || observed != (nativeActivationRuntimeFile{}) {
			t.Fatal("optional absence not preserved", err)
		}
		if _, err := os.Lstat(filepath.Join(host, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("companion was created", err)
		}
	}
	member := apkTransitionMember{Stream: "apk-data", Path: qualificationPackageCLIPath, Mode: 0750, Size: original.Identity.Size, SHA256: original.SHA256}
	if _, err := observeAPKRemovalConsumerImageAt(host, member, systemTestUID(t), systemTestGID(t), true); err == nil {
		t.Fatal("CLI was made optional")
	}
}
