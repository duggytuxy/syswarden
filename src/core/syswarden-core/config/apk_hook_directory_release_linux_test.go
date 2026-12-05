//go:build linux

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKClosedHookDirectoryReleaseRequiresOrderedMatchingRecords(t *testing.T) {
	for _, scenario := range []string{"unreleased", "intent-only", "without-quarantine", "complete", "changed-native", "changed-terminal"} {
		t.Run(scenario, func(t *testing.T) {
			execution := strings.Repeat("a", 64)
			host := t.TempDir()
			private := filepath.Join(host, apkHookMarkerPrivateRoot)
			if err := os.MkdirAll(private, 0700); err != nil {
				t.Fatal(err)
			}
			journalPath := t.TempDir()
			journal, err := os.OpenRoot(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			info, err := journal.Stat(".")
			if err != nil {
				t.Fatal(err)
			}
			id, err := apkDebtIdentity(info)
			if err != nil {
				t.Fatal(err)
			}
			binding := &APKHookMarkerBinding{Record: APKHookDirectoryMarker{ExecutionSHA256: execution}}
			marker, closure := []byte("original hook marker evidence\n"), []byte("original terminal closure\n")
			apkDebtTestWrite(t, journalPath, "terminal-closed.json", closure)
			hash := strings.Repeat("b", 64)
			plan := APKHookMarkerReleasePlan{Schema: APKHookMarkerReleaseSchema, ExecutionSHA256: execution, MarkerSHA256: nativeDebtDigest(marker), ClosureSHA256: nativeDebtDigest(closure), WorldSHA256: hash, DatabaseSHA256: hash, ArchivedPayloadSHA256: hash}
			if scenario == "changed-terminal" {
				plan.ClosureSHA256 = hash
			}
			for _, phase := range []string{"intent", "quarantined", "closed"} {
				if scenario == "unreleased" || scenario == "intent-only" && phase != "intent" || scenario == "without-quarantine" && phase == "quarantined" {
					continue
				}
				stepPlan := plan
				if scenario == "changed-native" && phase == "closed" {
					stepPlan.WorldSHA256 = strings.Repeat("c", 64)
				}
				name, err := APKHookMarkerReleaseRecordName(execution, phase)
				if err != nil {
					t.Fatal(err)
				}
				apkDebtTestWrite(t, private, name, apkDebtTestJSON(t, APKHookMarkerReleaseStep{Phase: phase, PlanSHA256: apkDebtJSONDigest(stepPlan), Plan: stepPlan}))
			}
			closed, err := verifyClosedAPKHookMarkerRelease(host, journal, marker, binding, id.UID, id.GID)
			if closed != (scenario == "complete") || (err == nil) != (scenario == "unreleased" || scenario == "complete") || errors.Is(err, os.ErrNotExist) {
				t.Fatal(scenario, closed, err)
			}
		})
	}
}

func TestAPKHookDirectoryBarrierRequiresReleaseAndAbsentNames(t *testing.T) {
	host := t.TempDir()
	private := filepath.Join(host, apkHookMarkerPrivateRoot)
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	journalPath := t.TempDir()
	journal, err := os.OpenRoot(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	parentPath := t.TempDir()
	if err := os.Chmod(parentPath, 0755); err != nil { // #nosec G302 -- Model the published APK directory mode on a test-owned temporary directory.
		t.Fatal(err)
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	execution := strings.Repeat("a", 64)
	binding := &APKHookMarkerBinding{Record: APKHookDirectoryMarker{ExecutionSHA256: execution}}
	directory, err := parent.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	generation, err := ObserveAPKHookFileGeneration(directory)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("filesystem handles unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	info, err := directory.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id, err := apkDebtIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	binding.Parent = APKHookDirectoryOrigin{Schema: APKHookDirectoryOriginSchema, Disposition: APKHookDirectoryDisposition, Device: id.Device, Inode: id.Inode, HandleSHA256: generation.HandleSHA256, BirthSeconds: generation.BirthSeconds, BirthNanoseconds: generation.BirthNanoseconds}
	binding.UID, binding.GID = id.UID, id.GID
	file, err := parent.OpenFile(binding.Name(), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	fileID, err := apkDebtIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	binding.OriginalDevice, binding.OriginalInode = fileID.Device, fileID.Inode
	binding.Record.Generation, err = ObserveAPKHookFileGeneration(file)
	if err != nil {
		t.Fatal(err)
	}
	marker, closure := []byte("marker evidence\n"), []byte("terminal evidence\n")
	apkDebtTestWrite(t, journalPath, "terminal-closed.json", closure)
	hash := strings.Repeat("b", 64)
	plan := APKHookMarkerReleasePlan{Schema: APKHookMarkerReleaseSchema, ExecutionSHA256: execution, MarkerSHA256: nativeDebtDigest(marker), ClosureSHA256: nativeDebtDigest(closure), ArchivedPayloadSHA256: hash, WorldSHA256: hash, DatabaseSHA256: hash}
	verify := func(closed bool) error {
		return verifyAPKHookMarkerDisposition(host, journal, parent, marker, binding, id.UID, id.GID, closed)
	}
	if err := verify(false); err != nil {
		t.Fatal("original terminal marker", err)
	}
	refuse := func() {
		t.Helper()
		if err := verify(true); err == nil || !strings.Contains(err.Error(), "finish the original APK hook directory release") {
			t.Fatal("unfinished release admitted for barrier", err)
		}
	}
	refuse()
	for _, phase := range []string{"intent", "quarantined", "closed"} {
		name, err := APKHookMarkerReleaseRecordName(execution, phase)
		if err != nil {
			t.Fatal(err)
		}
		apkDebtTestWrite(t, private, name, apkDebtTestJSON(t, APKHookMarkerReleaseStep{Phase: phase, PlanSHA256: apkDebtJSONDigest(plan), Plan: plan}))
		if phase != "closed" {
			refuse()
		}
	}
	if err := verify(true); err == nil {
		t.Fatal("closed records admitted a live marker")
	}
	if err := parent.Rename(binding.Name(), binding.ReleaseName()); err != nil {
		t.Fatal(err)
	}
	if err := verify(true); err == nil {
		t.Fatal("closed records admitted a live quarantine")
	}
	if err := parent.Remove(binding.ReleaseName()); err != nil {
		t.Fatal(err)
	}
	if err := verify(true); err != nil {
		t.Fatal("closed original directory", err)
	}
	binding.Parent.Inode++
	if err := verify(true); err == nil {
		t.Fatal("closed records admitted another directory")
	}
}
