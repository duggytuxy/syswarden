//go:build linux

package system

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAPKManagedPreflightRefusesDistinctMountsBeforeDispatch(t *testing.T) {
	for _, state := range []string{"present", "absent", "appeared", "replaced", "occupied"} {
		t.Run(state, func(t *testing.T) {
			host := t.TempDir()
			for _, name := range []string{"var", "etc/apk", "lib/apk/db"} {
				if err := os.MkdirAll(filepath.Join(host, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			db := []byte("P:unrelated\nV:1.0-r0\nA:x86_64\nF:etc\n\n")
			anchor := managedAPKFixtureRoot(t, host)
			if err := anchor.WriteFile("lib/apk/db/installed", db, 0600); err != nil {
				t.Fatal(err)
			}
			// The native reader requires the installed database to have the APK mode.
			if err := anchor.Chmod("lib/apk/db/installed", 0644); err != nil { // #nosec G302 -- [0644] Apply the native APK database mode so mount preflight reaches the intended check.
				t.Fatal(err)
			}
			hook := filepath.Join(host, apkTransitionGateDirectory)
			absent := state == "absent" || state == "appeared"
			if !absent {
				if err := os.Mkdir(hook, 0700); err != nil {
					t.Fatal(err)
				}
			}
			origin, err := captureManagedHookOriginAt(t.Context(), host)
			if err != nil || origin.Absent != absent {
				t.Fatal("wrong original hook directory", err)
			}
			if state == "replaced" {
				if err := os.Rename(hook, hook+".prior"); err != nil {
					t.Fatal(err)
				}
			}
			if state == "appeared" || state == "replaced" {
				if err := os.Mkdir(hook, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if state == "occupied" {
				if err := os.WriteFile(filepath.Join(hook, apkManagedHookName), []byte("administrator"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			expectedParent := hook
			if absent {
				expectedParent = filepath.Dir(hook)
			}
			changed := state != "present" && state != "absent"
			for _, distinct := range []bool{false, true} {
				called := false
				err := preflightAPKManagedHookMounts(t.Context(), host, *origin, func(journal, target *pinnedServiceDirectory) error {
					called = true
					if journal.file.Name() != filepath.Join(host, "var") || target.file.Name() != expectedParent {
						t.Fatal("wrong protected parent for mount preflight")
					}
					return compareAPKManagedMounts(journal, target, func(dir *pinnedServiceDirectory) (uint64, error) {
						id, err := apkManagedDirectoryMount(dir)
						if distinct && dir == target {
							id++
						}
						return id, err
					})
				})
				if called == changed || (err != nil) != (distinct || changed) {
					t.Fatalf("unexpected preflight distinct=%v compared=%v: %v", distinct, called, err)
				}
				if _, err := os.Stat(filepath.Join(host, "var/backups")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("preflight created the journal ancestry")
				}
				if state == "absent" {
					if _, err := os.Lstat(hook); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("preflight created the public directory")
					}
				}
			}
		})
	}
}

func TestAPKManagedClosureRecordFitsMaximumSignedInputs(t *testing.T) {
	raw, err := apkLauncherCanonical(apkManagedInstallClosed{Release: apkManagedRelease{
		Manifest: bytes.Repeat([]byte{'m'}, maxManifestBytes), Signature: bytes.Repeat([]byte{'s'}, maxSignatureAssetBytes),
	}})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := writeAPKHookDirectoryRecord(dir, "other.json", raw); err == nil {
		t.Fatal("other hook records lost their original bound")
	}
	if err := writeBoundedAPKHookDirectoryRecord(dir, apkManagedInstallRecord, raw, maxAPKManagedInstallRecord); err != nil {
		t.Fatal(err)
	}
	read, err := readAPKTransitionBytes(dir, apkManagedInstallRecord, maxAPKManagedInstallRecord)
	if err != nil || !bytes.Equal(read, raw) {
		t.Fatal("managed closure readback differs", err)
	}
}
