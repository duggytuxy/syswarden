//go:build linux

package system

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Structural test data only, never a native runtime or authentication claim.
func nativeRPMGuardContractFixture(t *testing.T, state *nativeRPMStateObservation) *nativeRPMGuardContract {
	t.Helper()
	startup := &nativeRPMStartupContract{Schema: "syswarden-rpm-startup-census/v1", RuntimeSHA256: state.RuntimeSHA256, Files: map[string]nativeRPMQueryImage{}, Absent: map[string]bool{}, Parents: map[string]nativeRPMQueryIdentity{}, Directories: map[string][]string{}}
	for _, name := range []string{"/usr/bin/rpm", "/etc/ld.so.cache"} {
		startup.Files[name] = nativeRPMQueryImage{Path: name, Identity: nativeRPMQueryIdentity{Device: 1, Inode: uint64(len(startup.Files) + 200), Links: 1, Size: 4, Mode: 0755}, SHA256: strings.Repeat("d", 64)}
	}
	parents := map[string]bool{}
	addParents := func(name string) {
		for current := name; ; current = filepath.Dir(current) {
			parents[current] = true
			if current == "/" {
				break
			}
		}
	}
	for name := range startup.Files {
		addParents(filepath.Dir(name))
	}
	for _, name := range nativeRPMStartupForbidden() {
		startup.Absent[name] = true
		addParents(filepath.Dir(name))
	}
	for _, name := range nativeRPMStartupTrees() {
		startup.Directories[name] = []string{}
		addParents(name)
	}
	for name := range parents {
		startup.Parents[name] = nativeRPMQueryIdentity{Device: 1, Inode: 100, Mode: 0755}
	}
	image := startup.Files["/usr/bin/rpm"]
	guard := &nativeRPMGuardContract{Schema: "syswarden-rpm-native-guard-contract/v1", Installer: nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: image.Identity.Inode, Links: 1, Size: 4, Mode: 0100755}, SHA256: image.SHA256}, LockPath: nativeRPMTransactionLockPath, Lock: nativeRPMQueryIdentity{Device: 1, Inode: 300, Links: 1, Mode: 0644}, RuntimeSHA256: state.RuntimeSHA256, Startup: startup, Environment: nativeRPMGuardEnvironment(), WorkingDirectory: "/"}
	nativeRPMGuardResealFixture(t, guard)
	if err := validateNativeRPMGuardContract(guard, state); err != nil {
		t.Fatal(err)
	}
	return guard
}
func nativeRPMGuardResealFixture(t *testing.T, guard *nativeRPMGuardContract) {
	t.Helper()
	var err error
	guard.Startup.SHA256, err = nativeRPMStartupDigest(guard.Startup)
	if err != nil {
		t.Fatal(err)
	}
	guard.StartupSHA256 = guard.Startup.SHA256
}
func TestNativeRPMGuardRefusesResealedStartupAuthorityChanges(t *testing.T) {
	for _, name := range []string{"missing-absence", "literal-home", "working-directory", "popt-membership", "loader-environment", "installer-substitution", "lock-substitution", "orphan-member", "orphan-parent", "unprotected-parent", "runtime-substitution"} {
		t.Run(name, func(t *testing.T) {
			state := &nativeRPMStateObservation{RuntimeSHA256: strings.Repeat("f", 64)}
			guard := nativeRPMGuardContractFixture(t, state)
			switch name {
			case "missing-absence":
				delete(guard.Startup.Absent, "/root/.popt")
			case "literal-home":
				delete(guard.Startup.Absent, "/~")
			case "working-directory":
				guard.WorkingDirectory = "/root"
			case "popt-membership":
				guard.Startup.Directories["/etc/popt.d"] = []string{"alias"}
				guard.Startup.Files["/etc/popt.d/alias"] = nativeRPMQueryImage{Path: "/etc/popt.d/alias", Identity: nativeRPMQueryIdentity{Device: 1, Inode: 400, Links: 1, Size: 4, Mode: 0644}, SHA256: strings.Repeat("e", 64)}
			case "loader-environment":
				guard.Environment = append(guard.Environment, "LD_PRELOAD=/tmp/extra.so")
			case "installer-substitution":
				guard.Installer.Identity.Inode++
			case "lock-substitution":
				guard.LockPath = "/tmp/.rpm.lock"
			case "orphan-member":
				guard.Startup.Directories["/usr/lib64/rpm-plugins"] = []string{"unknown.so"}
			case "orphan-parent":
				delete(guard.Startup.Parents, "/usr/lib64")
			case "unprotected-parent":
				id := guard.Startup.Parents["/usr/lib64"]
				id.Mode = 0777
				guard.Startup.Parents["/usr/lib64"] = id
			case "runtime-substitution":
				guard.Startup.RuntimeSHA256 = strings.Repeat("a", 64)
			}
			nativeRPMGuardResealFixture(t, guard)
			if err := validateNativeRPMGuardContract(guard, state); err == nil {
				t.Fatal("resealed startup authority change was accepted")
			}
		})
	}
}
func TestNativeRPMGuardSerializedContractCannotAuthorize(t *testing.T) {
	state := &nativeRPMStateObservation{RuntimeSHA256: strings.Repeat("f", 64)}
	guard := nativeRPMGuardContractFixture(t, state)
	raw, err := json.Marshal(guard)
	if err != nil {
		t.Fatal(err)
	}
	var decoded nativeRPMGuardContract
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	process := &nativeRPMGuardProcess{}
	handoff := &nativeUpdateHandoff{execution: nativeUpdateExecution{RPMContract: &nativeRPMExecutionContract{Guard: &decoded}}}
	if err := process.Authorize(t.Context(), handoff); err == nil {
		t.Fatal("serialized startup observation supplied live guard authority")
	}
}

func TestNativeRPMGuardWorkingDirectoryBindsActualRoot(t *testing.T) {
	state := &nativeRPMStateObservation{RuntimeSHA256: strings.Repeat("f", 64)}
	guard := nativeRPMGuardContractFixture(t, state)
	info, err := os.Stat("/")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := nativeRPMQueryInfo(info, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	guard.Startup.Parents["/"] = identity
	t.Chdir("/")
	if err := validateNativeRPMGuardWorkingDirectory(guard); err != nil {
		t.Fatal("actual retained working directory refused", err)
	}
	changed := identity
	changed.Inode++
	guard.Startup.Parents["/"] = changed
	if err := validateNativeRPMGuardWorkingDirectory(guard); err == nil {
		t.Fatal("working directory substitution accepted")
	}
	guard.Startup.Parents["/"] = identity
	t.Chdir(t.TempDir())
	if err := validateNativeRPMGuardWorkingDirectory(guard); err == nil {
		t.Fatal("unapproved live working directory accepted")
	}
}

type nativeRPMDiagnosticExit int

func (e nativeRPMDiagnosticExit) Error() string { return "diagnostic child exit" }
func (e nativeRPMDiagnosticExit) ExitCode() int { return int(e) }
func TestNativeRPMHelperDiagnosticFailureHidesNestedExitAuthority(t *testing.T) {
	failure := &nativeRPMQueryHelperFailure{Stage: "helper-process", ExitCode: 1, cause: errors.Join(nativeRPMDiagnosticExit(1), errors.New("output copy failed"))}
	var exit interface{ ExitCode() int }
	if errors.As(failure, &exit) {
		t.Fatal("supervision failure exposed native exit authority")
	}
	if failure.ExitCode != 1 || !strings.Contains(failure.Error(), "output copy failed") {
		t.Fatal("raw process diagnostic was lost")
	}
}

func TestNativeRPMGuardBindsSystemMacroCensusToQueryProof(t *testing.T) {
	for _, change := range []string{"unchanged", "missing", "changed-bytes", "extra", "duplicate-query"} {
		t.Run(change, func(t *testing.T) {
			state := &nativeRPMStateObservation{RuntimeSHA256: strings.Repeat("f", 64)}
			guard := nativeRPMGuardContractFixture(t, state)
			name := "/etc/rpm/macros.image-language-conf"
			image := nativeRPMQueryImage{Path: name, Identity: nativeRPMQueryIdentity{Device: 1, Inode: 401, Links: 1, Size: 23, Mode: 0644}, SHA256: "f3d8a6d88ed2f586a263a15678f52a6f7cc88faafe55c8114df871c26815ccd9"}
			state.Runtime = []nativeRPMQueryImage{image}
			guard.Startup.Files[name] = image
			guard.Startup.Directories["/etc/rpm"] = []string{"macros.image-language-conf"}
			switch change {
			case "missing":
				delete(guard.Startup.Files, name)
				guard.Startup.Directories["/etc/rpm"] = []string{}
			case "changed-bytes":
				image.SHA256 = strings.Repeat("e", 64)
				guard.Startup.Files[name] = image
			case "extra":
				image.Path = "/etc/rpm/macros.extra"
				image.Identity.Inode++
				guard.Startup.Files[image.Path] = image
				guard.Startup.Directories["/etc/rpm"] = []string{"macros.extra", "macros.image-language-conf"}
			case "duplicate-query":
				state.Runtime = append(state.Runtime, image)
			}
			nativeRPMGuardResealFixture(t, guard)
			err := validateNativeRPMGuardContract(guard, state)
			if (err == nil) != (change == "unchanged") {
				t.Fatal("system macro census did not require exact query correspondence", err)
			}
		})
	}
}

func TestNativeRPMGuardLoaderReviewDoesNotEnablePublicDispatch(t *testing.T) {
	guard, review := nativeRPMLoaderReviewedFixture(t)
	h := &nativeUpdateHandoff{
		plan:   &nativeUpdatePreparation{Format: packageFormatRPM},
		digest: strings.Repeat("b", 64),
		execution: nativeUpdateExecution{RPMContract: &nativeRPMExecutionContract{
			Schema: "syswarden-rpm-execution-contract/v3", Guard: guard, Review: review,
		}},
	}
	if err := h.run(t.Context(), "/unused.rpm"); err == nil || err.Error() != "RPM native transaction guard is not admitted" {
		t.Fatal("loader review changed the public RPM refusal", err)
	}
	// The review is structurally valid, but no live consumer holds these
	// observations. This specific refusal precedes every file open and spawn.
	var before, after unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_CHILDREN, &before); err != nil {
		t.Fatal(err)
	}
	child, err := startNativeRPMGuard(t.Context(), h)
	if child != nil || err == nil || err.Error() != "RPM guard startup and runtime binding differs" {
		t.Fatal("serialized loader review reached guard startup without a live consumer", child, err)
	}
	if err := unix.Getrusage(unix.RUSAGE_CHILDREN, &after); err != nil || before != after {
		t.Fatal("guard refusal changed reaped child resource counters", err)
	}
	process := &nativeRPMGuardProcess{}
	if err := process.Authorize(t.Context(), h); err == nil {
		t.Fatal("current serialized loader review supplied live execution authority")
	}
}
