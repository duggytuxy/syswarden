//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func apkHostPreservationFixture(t *testing.T) ([]apkTransitionHostEntry, []apkTransitionHostEntry, apkTransitionPlan) {
	t.Helper()
	f := newAPKExecutionTestFixture(t)
	var plan apkTransitionPlan
	raw, err := os.ReadFile(filepath.Join(f.preparation.Directory, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	original, err := captureAPKTransitionHost(t.Context(), f.services.hostRoot)
	if err != nil {
		t.Fatal(err)
	}
	database := strings.Replace(apkRetentionFixtureDatabase(), "V:4.10.4-r0", "V:"+strings.TrimPrefix(plan.CandidateVersion, "v")+"-r0", 1)
	database = strings.Replace(database, "C:"+apkRetentionFixtureChecksum, "C:"+plan.CandidateAPKChecksum, 1)
	world := plan.PackageName + "><" + plan.CandidateAPKChecksum + "\n" + strings.Join(plan.RetainedDependencyNames, "\n") + "\n"
	// Model the native manager's atomic replacement, never a host database.
	for relative, content := range map[string]string{"etc/apk/world": world, "lib/apk/db/installed": database} {
		name := filepath.Join(f.services.hostRoot, relative)
		if err := os.WriteFile(name+".new", []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(name+".new", name); err != nil {
			t.Fatal(err)
		}
	}
	current, err := captureAPKTransitionHost(t.Context(), f.services.hostRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := attestAPKExecutionHost(original, current, plan); err != nil {
		t.Fatal("valid atomic native replacement refused", err)
	}
	return original, current, plan
}

func TestAPKHostPreservationBindsNativeFilesystemAuthority(t *testing.T) {
	original, current, plan := apkHostPreservationFixture(t)
	for _, path := range []string{"etc", "etc/apk", "lib", "lib/apk", "lib/apk/db", "etc/apk/world", "lib/apk/db/installed"} {
		for _, change := range []string{"owner", "group", "mode", "device", "kind", "absent", "link-target"} {
			t.Run(path+"/"+change, func(t *testing.T) {
				altered := slices.Clone(current)
				index := slices.IndexFunc(altered, func(e apkTransitionHostEntry) bool { return e.Path == path })
				if index < 0 {
					t.Fatal("fixture is incomplete")
				}
				entry := &altered[index]
				switch change {
				case "owner":
					entry.Identity.UID++
				case "group":
					entry.Identity.GID++
				case "mode":
					entry.Identity.Mode ^= 0040
				case "device":
					entry.Identity.Device++
				case "kind":
					entry.Identity.Mode = entry.Identity.Mode&^syscall.S_IFMT | syscall.S_IFLNK
				case "absent":
					entry.Absent = true
				case "link-target":
					entry.LinkTarget = "unapproved-target"
				}
				if err := attestAPKExecutionHost(original, altered, plan); err == nil {
					t.Fatal("changed native filesystem authority accepted")
				}
			})
		}
	}
	for _, path := range []string{"etc", "etc/apk", "lib", "lib/apk", "lib/apk/db"} {
		t.Run(path+"/replacement", func(t *testing.T) {
			altered := slices.Clone(current)
			for i := range altered {
				if altered[i].Path == path {
					altered[i].Identity.Inode++
				}
			}
			if err := attestAPKExecutionHost(original, altered, plan); err == nil {
				t.Fatal("replaced native ancestor accepted")
			}
		})
	}
	for _, path := range []string{"etc/apk/world", "lib/apk/db/installed"} {
		t.Run(path+"/hard-link", func(t *testing.T) {
			altered := slices.Clone(current)
			for i := range altered {
				if altered[i].Path == path {
					altered[i].Identity.Links++
				}
			}
			if err := attestAPKExecutionHost(original, altered, plan); err == nil {
				t.Fatal("linked native database accepted")
			}
		})
	}
}

func TestAPKHostPreservationRejectsAmbiguousInventories(t *testing.T) {
	original, current, plan := apkHostPreservationFixture(t)
	for _, originalSide := range []bool{false, true} {
		for _, change := range []string{"duplicate", "missing", "unknown", "unordered", "noncanonical"} {
			t.Run(map[bool]string{false: "result", true: "original"}[originalSide]+"/"+change, func(t *testing.T) {
				source := current
				if originalSide {
					source = original
				}
				altered := slices.Clone(source)
				switch change {
				case "duplicate":
					altered = append(altered, altered[0])
				case "missing":
					altered = slices.Delete(altered, slices.IndexFunc(altered, func(e apkTransitionHostEntry) bool { return e.Path == "lib/apk" }), slices.IndexFunc(altered, func(e apkTransitionHostEntry) bool { return e.Path == "lib/apk" })+1)
				case "unknown":
					altered = append(altered, apkTransitionHostEntry{Path: "unexpected", Absent: true})
				case "unordered":
					altered[0], altered[1] = altered[1], altered[0]
				case "noncanonical":
					altered = append(altered, apkTransitionHostEntry{Path: "etc/apk/../apk/world", Absent: true})
				}
				before, after := original, altered
				if originalSide {
					before, after = altered, current
				}
				if err := attestAPKExecutionHost(before, after, plan); err == nil {
					t.Fatal("ambiguous inventory accepted")
				}
			})
		}
	}
}

func TestAPKHostPreservationWithholdsCompletionAfterNativeAuthorityDrift(t *testing.T) {
	for _, change := range []string{"directory-mode", "database-mode", "directory-replacement"} {
		t.Run(change, func(t *testing.T) {
			f := newAPKExecutionTestFixture(t)
			t.Cleanup(func() {
				if change == "directory-mode" {
					if err := os.Chmod(filepath.Join(f.services.hostRoot, "etc/apk"), 0700); err != nil { // #nosec G302 -- restore the private test directory owner traversal for TempDir cleanup
						t.Error(err)
					}
				}
			})
			runner := func(ctx context.Context, p *verifiedPreparedAPKTransition, overlay *os.File, args []string, out io.Writer) error {
				if err := f.run(ctx, p, overlay, args, out); err != nil {
					return err
				}
				switch change {
				case "directory-mode":
					return os.Chmod(filepath.Join(f.services.hostRoot, "etc/apk"), 0500) // #nosec G302 -- read-only private directory fixture; owner traversal remains necessary
				case "database-mode":
					return os.Chmod(filepath.Join(f.services.hostRoot, "etc/apk/world"), 0400)
				default:
					original := filepath.Join(f.services.hostRoot, "lib/apk")
					if err := os.Rename(original, original+".retained"); err != nil {
						return err
					}
					if err := os.Mkdir(original, 0700); err != nil {
						return err
					}
					return os.Rename(filepath.Join(original+".retained", "db"), filepath.Join(original, "db"))
				}
			}
			err := f.execute(t.Context(), apkExecutionTestAuthority(), apkExecutionServices{run: runner})
			var failure *APKTransitionExecutionError
			if !errors.As(err, &failure) || !failure.Unresolved || f.calls != 1 {
				t.Fatal("native authority drift did not retain unresolved execution", err)
			}
			assertAPKExecutionState(t, f, "unresolved", true)
			assertAPKExecutionState(t, f, "completed", false)
		})
	}
}

func TestAPKHostPreservationAcceptsOnlyNativeDirectoryBookkeeping(t *testing.T) {
	original, current, plan := apkHostPreservationFixture(t)
	for _, path := range []string{"etc", "etc/apk", "lib", "lib/apk", "lib/apk/db"} {
		for i := range current {
			if current[i].Path != path {
				continue
			}
			current[i].Identity.Size++
			current[i].Identity.Links++
			current[i].Identity.ModifiedSec++
			current[i].Identity.ChangedSec++
		}
	}
	if err := attestAPKExecutionHost(original, current, plan); err != nil {
		t.Fatal("native directory bookkeeping incorrectly treated as authority drift", err)
	}
}
