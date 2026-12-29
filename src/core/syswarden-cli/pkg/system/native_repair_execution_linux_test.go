//go:build linux

package system

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func nativeRepairTestDirectory(t *testing.T) *pinnedServiceDirectory {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	directory, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closeAPKExecutionDirectory(directory); err != nil {
			t.Error(err)
		}
	})
	return directory
}

func TestNativeRepairLiveInventoryBindsForwardPhase(t *testing.T) {
	for _, state := range []string{"armed", "started", "one-ack", "all-acks", "missing-start", "skipped-ack", "extra-intent", "previous-result", "closed", "helper-name", "out-of-order", "excess-count"} {
		t.Run(state, func(t *testing.T) {
			directory := nativeRepairTestDirectory(t)
			names := []string{"execution-plan.json", "execution-approval.json", "armed.json", nativeRepairHelper, nativeRepairSocket}
			started := state != "armed"
			acknowledged := 0
			switch state {
			case "one-ack", "out-of-order", "missing-start":
				acknowledged = 1
			case "all-acks", "skipped-ack":
				acknowledged = 4
			case "excess-count":
				acknowledged = 5
			}
			if started && state != "missing-start" {
				names = append(names, "native-started.json")
			}
			for index, phase := range nativeRepairPhases(false) {
				if index < acknowledged && !(state == "skipped-ack" && index == 1) {
					names = append(names, "native-hook-"+phase+".json")
				}
			}
			switch state {
			case "extra-intent":
				names = append(names, "foreign-intent.json")
			case "previous-result":
				names = append(names, "native-result.json")
			case "closed":
				names = append(names, "terminal-closed.json")
			case "helper-name":
				names[3] = "candidate-helper"
			case "out-of-order":
				names[len(names)-1] = "native-hook-post-install.json"
			}
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(directory.file.Name(), name), []byte("fixture\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := nativeRepairLiveInventory(directory, started, acknowledged, nativeRepairPhases(false))
			valid := state == "armed" || state == "started" || state == "one-ack" || state == "all-acks"
			if (err == nil) != valid {
				t.Fatal("incorrect live phase inventory", state, err)
			}
		})
	}
}

func TestNativeRepairAdmissionSeparatesFixedRepairAndUpdateGates(t *testing.T) {
	digest := strings.Repeat("a", 64)
	repair, err := nativeRepairGate(digest)
	if err != nil {
		t.Fatal(err)
	}
	update, err := nativeUpdateGate(digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"exact", "update", "other-root", "other-helper", "other-command", "extra-command", "uppercase"} {
		raw := append([]byte(nil), repair...)
		switch state {
		case "update":
			raw = update
		case "other-root":
			raw = []byte(strings.Replace(string(raw), nativeRepairRoot, nativeUpdateRoot, 1))
		case "other-helper":
			raw = []byte(strings.Replace(string(raw), "repair-helper", "candidate-helper", 1))
		case "other-command":
			raw = []byte(strings.Replace(string(raw), "internal-native-repair-hook", "internal-native-update-hook", 1))
		case "extra-command":
			raw = append(raw, []byte("echo approved\n")...)
		case "uppercase":
			raw = []byte(strings.ReplaceAll(string(raw), digest, strings.ToUpper(digest)))
		}
		actual, err := nativeRepairAdmissionExecutionDigest(raw)
		if (err == nil) != (state == "exact") || err == nil && actual != digest {
			t.Fatal("incorrect repair gate admission", state, err)
		}
	}
	if _, err := nativeAdmissionExecutionDigest(repair); err == nil {
		t.Fatal("repair gate acquired update authority")
	}
}

func TestNativeRepairResourceRetirementRequiresExactOwnedObject(t *testing.T) {
	for _, state := range []string{"dispatcher", "socket", "missing", "changed-bytes", "changed-inode", "changed-mode", "foreign-socket"} {
		t.Run(state, func(t *testing.T) {
			directory := nativeRepairTestDirectory(t)
			name := "active-hook"
			raw := []byte("#!/bin/sh\nexit 1\n")
			var dispatcher *apkTransitionHostEntry
			var listener *net.UnixListener
			if state == "socket" || state == "foreign-socket" {
				name = nativeRepairSocket
				var err error
				listener, err = net.ListenUnix("unixpacket", &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d/%s", directory.fd, name), Net: "unixpacket"})
				if err != nil {
					t.Fatal(err)
				}
				listener.SetUnlinkOnClose(false)
				if err := listener.Close(); err != nil {
					t.Fatal(err)
				}
				if err := directory.root.Chmod(name, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(filepath.Join(directory.file.Name(), name), raw, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				value, err := readAPKNativeHookMode(directory.root, name, 0700)
				if err != nil {
					t.Fatal(err)
				}
				dispatcher = &value
			}
			info, err := directory.root.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			identity := apkTransitionStat(info.Sys().(*syscall.Stat_t))
			switch state {
			case "missing":
				if err := directory.root.Remove(name); err != nil {
					t.Fatal(err)
				}
			case "changed-bytes":
				if err := os.WriteFile(filepath.Join(directory.file.Name(), name), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "changed-inode", "foreign-socket":
				if err := directory.root.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(directory.file.Name(), name), raw, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "changed-mode":
				if err := directory.root.Chmod(name, 0755); err != nil { // #nosec G302 -- [0755] Change the repair resource mode to test refusal of an altered owned object.
					t.Fatal(err)
				}
			}
			err = retireNativeRepairResource(directory, name, identity, dispatcher)
			valid := state == "dispatcher" || state == "socket" || state == "missing"
			if (err == nil) != valid {
				t.Fatal("incorrect exact resource retirement", state, err)
			}
			_, statErr := directory.root.Lstat(name)
			if valid && !os.IsNotExist(statErr) || !valid && statErr != nil {
				t.Fatal("resource retirement lost ownership boundary", state, statErr)
			}
		})
	}
}

func nativeRepairLiveMemberFixture(t *testing.T, member string, process apkNativeProcess) nativeRepairExecution {
	t.Helper()
	execution := nativeRepairContractFixture()
	if member == qualificationPackageCLIPath {
		execution.Source.Tool = process
	} else {
		execution.Source.Observation.Core = &process
	}
	for i := range execution.Source.Origin.Artifact.Archive.Members {
		entry := &execution.Source.Origin.Artifact.Archive.Members[i]
		if entry.Path == member {
			entry.SHA256, entry.Size = process.Executable.SHA256, process.Executable.Identity.Size
		}
	}
	if err := validateNativeRepairExecution(execution); err != nil {
		t.Fatal("invalid exact reinstall fixture", err)
	}
	return execution
}

func TestNativeRepairCoordinatorRejectsNewProcessBeforeReplacement(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	root, original := nativeRunningSourceFixture(t, qualificationPackageCLIPath)
	execution := nativeRepairLiveMemberFixture(t, qualificationPackageCLIPath, original)
	for _, state := range []string{"exact", "new-pid", "new-start", "new-parent", "new-inode", "same-version-new-bytes", "new-links", "foreign-original"} {
		current := original
		approved := original
		switch state {
		case "new-pid":
			current.PID++
		case "new-start":
			current.Start++
		case "new-parent":
			current.ParentPID++
		case "new-inode":
			current.Executable.Identity.Inode++
		case "same-version-new-bytes":
			current.Executable.SHA256 = strings.Repeat("e", 64)
		case "new-links":
			current.Executable.Identity.Links = 0
		case "foreign-original":
			approved.Executable.Identity.Inode++
		}
		err := verifyNativeRepairCoordinatorAt(t.Context(), root, execution, current, approved, "pre-install")
		if (err == nil) != (state == "exact") {
			t.Fatal("incorrect original coordinator admission", state, err)
		}
	}
}

func TestNativeRepairCLIAndCoreRequireOriginalNamedDPKGPhases(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	for _, member := range []string{qualificationPackageCLIPath, nativeActivationCorePath} {
		t.Run(filepath.Base(member), func(t *testing.T) {
			root, _, _, held := nativeRetainedProcessReplacementFixture(t, member)
			execution := nativeRepairLiveMemberFixture(t, member, held)
			canonical := filepath.Join(root, member)
			backup := canonical + ".dpkg-tmp"
			// Exact reinstall publishes the original bytes in a distinct inode.
			raw, err := readSystemTestFileAt(root, systemFixtureRelative(t, root, backup))
			if err != nil {
				t.Fatal(err)
			}
			if err := writeSystemTestFileAt(root, member, raw, 0750); err != nil { // The new inode must have the executable mode of the reinstalled payload.
				t.Fatal(err)
			}
			h := &nativeRepairHandoff{execution: execution, inputs: &nativePayloadObservationInputs{Source: execution.Source.Origin.Artifact}}
			check := func(current apkNativeProcess, phase string, allowed bool) {
				t.Helper()
				var err error
				if member == qualificationPackageCLIPath {
					err = verifyNativeRepairCoordinatorAt(t.Context(), root, execution, current, held, phase)
				} else {
					observation := execution.Source.Observation
					observation.Core = &current
					err = h.attestHookObservationAt(t.Context(), root, observation, phase)
				}
				if (err == nil) != allowed {
					t.Fatalf("phase %s expected allowed=%t: %v", phase, allowed, err)
				}
			}
			check(held, "post-remove", true)
			for _, phase := range []string{"pre-remove", "pre-install", "post-install"} {
				check(held, phase, false)
			}
			if err := os.Remove(backup); err != nil {
				t.Fatal(err)
			}
			unlinked, err := observeAPKNativeProcess(t.Context(), held.PID)
			if err != nil {
				t.Fatal(err)
			}
			check(unlinked, "post-install", true)
			check(unlinked, "post-remove", false)
		})
	}
}
