//go:build linux

package system

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func nativeCoordinatorReplacementFixture(t *testing.T) (string, nativeUpdateExecution, apkNativeProcess, apkNativeProcess) {
	t.Helper()
	return nativeRetainedProcessReplacementFixture(t, qualificationPackageCLIPath)
}

func nativeRunningSourceFixture(t *testing.T, member string) (string, apkNativeProcess) {
	t.Helper()
	root := t.TempDir()
	binary := filepath.Join(root, member)
	if err := os.MkdirAll(filepath.Dir(binary), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	source, err := os.ReadFile("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, source, 0750); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal(err)
	}
	if err := os.Chmod(binary, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	expected, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	parentImage, err := os.Stat("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(binary, "120") // #nosec G204 -- Execute the private copy of /usr/bin/sleep with a fixed duration to observe process identity, without a shell.
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	// Start can return while procfs still exposes the forked test image.
	// Establish the named sleep inode before recording the fixture preimage.
	executable := fmt.Sprintf("/proc/%d/exe", child.Process.Pid)
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, err := os.Stat(executable)
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(expected, current) {
			break
		}
		if !os.SameFile(parentImage, current) || time.Now().After(deadline) {
			t.Fatal("fixture child did not enter the named source executable")
		}
		time.Sleep(2 * time.Millisecond)
	}
	original, err := observeAPKNativeProcess(t.Context(), child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if original.Executable.Identity != apkTransitionStat(expected.Sys().(*syscall.Stat_t)) || original.Executable.SHA256 != apkTransitionDigest(source) {
		t.Fatal("running fixture does not match the original source executable")
	}
	return root, original
}

func nativeRetainedProcessReplacementFixture(t *testing.T, member string) (string, nativeUpdateExecution, apkNativeProcess, apkNativeProcess) {
	t.Helper()
	root, original := nativeRunningSourceFixture(t, member)
	binary := filepath.Join(root, member)
	candidate := []byte("authenticated candidate executable fixture\n")
	for _, phase := range []string{"pre-remove", "pre-install"} {
		if err := attestDEBProcessPhase(t.Context(), root, member, apkTransitionDigest(candidate), original, original, original.Executable, phase); err != nil {
			t.Fatalf("original named executable before unpack at %s: %v", phase, err)
		}
	}
	// This is dpkg's ordinary regular-file replacement: a backup hardlink,
	// followed by renaming the new payload over the canonical name.
	if err := os.Link(binary, binary+".dpkg-tmp"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary+".dpkg-new", candidate, 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.Chmod(binary+".dpkg-new", 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.Rename(binary+".dpkg-new", binary); err != nil {
		t.Fatal(err)
	}
	current, err := observeAPKNativeProcess(t.Context(), original.PID)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := os.Stat(binary + ".dpkg-tmp")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	if original.Executable.Identity.Links != 1 || current.Executable.Identity.Links != 1 ||
		apkTransitionStat(backup.Sys().(*syscall.Stat_t)) != current.Executable.Identity ||
		!sameDEBInode(original.Executable.Identity, current.Executable.Identity) ||
		current.Executable.SHA256 != original.Executable.SHA256 || os.SameFile(backup, canonical) {
		t.Fatal("fixture must retain the executing source at its only backup link and install a distinct candidate")
	}
	plan := nativeUpdateExecution{Format: packageFormatDEB, SourceContract: nativeUpdateProtocol, CandidateCLISHA256: apkTransitionDigest(candidate)}
	return root, plan, original, current
}

func TestNativeUpdateCoordinatorAttestsActualDPKGBackupAndFinalUnlink(t *testing.T) {
	root, plan, original, current := nativeCoordinatorReplacementFixture(t)
	// The generic matcher accepts identical snapshots. Its allowance for a
	// changed process observation still requires the old executable to be unlinked.
	changedOriginal := original
	changedOriginal.Executable.Identity.ChangedNS = (current.Executable.Identity.ChangedNS + 1) % 1e9
	if sameAPKCoordinatorProcess(current, changedOriginal, "post-upgrade") {
		t.Fatal("shared APK matcher admitted dpkg's intermediate backup")
	}
	if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, plan, current, original, &original.Executable, "post-remove"); err != nil {
		t.Fatal(err)
	}
	if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, plan, current, original, &original.Executable, "post-install"); err == nil {
		t.Fatal("post-install adopted a retained native backup")
	}
	if err := os.Remove(filepath.Join(root, qualificationPackageCLIPath) + ".dpkg-tmp"); err != nil {
		t.Fatal(err)
	}
	unlinked, err := observeAPKNativeProcess(t.Context(), original.PID)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, plan, unlinked, original, &original.Executable, "post-install"); err != nil {
		t.Fatal(err)
	}
	if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, plan, unlinked, original, &original.Executable, "post-remove"); err == nil {
		t.Fatal("post-remove adopted a missing backup")
	}
}

func TestNativeUpdateCoordinatorRecordBindsEqualSnapshotsToDPKGPhase(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	root, execution, _, live := nativeCoordinatorReplacementFixture(t)
	base := t.TempDir()
	execution.PreparationSHA256 = apkTransitionDigest([]byte("approved preparation"))
	prepPath := filepath.Join(base, "preparation-"+execution.PreparationSHA256)
	if err := os.Mkdir(prepPath, 0700); err != nil {
		t.Fatal(err)
	}
	prep, err := openNativeUpdateDirectory(prepPath)
	if err != nil {
		t.Fatal(err)
	}
	defer prep.close()
	member := nativeUpdateMember{Path: qualificationPackageCLIPath, Kind: "file", Mode: 0750, Size: live.Executable.Identity.Size, SHA256: live.Executable.SHA256}
	payload, err := apkExecutionJSON([]nativeUpdateObservedMember{{member, live.Executable.Identity}})
	if err != nil {
		t.Fatal(err)
	}
	execution.Original.SourcePayloadSHA256 = apkTransitionDigest(payload[:len(payload)-1])
	raw, err := apkExecutionJSON(execution)
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(raw)
	path := filepath.Join(base, "execution-"+digest)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openNativeUpdateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := writeAPKTransitionBytes(dir, "execution-plan.json", raw); err != nil {
		t.Fatal(err)
	}
	// Model a kernel that returned the same timestamp for both process
	// observations. The real running process still holds the source inode.
	armed := nativeUpdateArmed{Schema: nativeUpdateHandoffSchema, Coordinator: live, ExecutionSHA256: digest}
	if err := nativeUpdateWrite(dir, "armed.json", armed); err != nil {
		t.Fatal(err)
	}
	var decoded nativeUpdateArmed
	wire, err := nativeUpdateRead(dir, "armed.json", &decoded)
	if err != nil {
		t.Fatal(err)
	}
	// The installed pre-invoke helper can predate the new writer. Check
	// the independent, strict seven-field canonical v1 decoder it runs.
	var legacy struct {
		Schema          string                      `json:"schema"`
		ExecutionSHA256 string                      `json:"execution_sha256"`
		ApprovalSHA256  string                      `json:"approval_sha256"`
		Coordinator     apkNativeProcess            `json:"coordinator"`
		Helper          nativeActivationRuntimeFile `json:"helper"`
		Dispatcher      apkTransitionHostEntry      `json:"dispatcher"`
		Socket          apkTransitionIdentity       `json:"socket"`
	}
	if err := decodeAPKTransitionJSON(wire, &legacy); err != nil || legacy.Coordinator != live || legacy.ExecutionSHA256 != digest {
		t.Fatal("installed v1 helper cannot read the new writer's exact original record", err)
	}
	check := func(phase string, allowed bool) {
		t.Helper()
		if err := verifyNativeUpdateCoordinatorRecordAt(t.Context(), root, dir, decoded, phase); (err == nil) != allowed {
			t.Fatalf("phase %s expected allowed=%t: %v", phase, allowed, err)
		}
	}
	check("post-remove", false)
	if err := writeAPKTransitionBytes(prep, debSourcePayloadName, payload); err != nil {
		t.Fatal(err)
	}
	check("post-remove", true)
	for _, phase := range []string{"pre-remove", "pre-install", "post-install"} {
		check(phase, false)
	}
	replaced, err := json.Marshal([]nativeUpdateObservedMember{{member, apkTransitionIdentity{Inode: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prepPath, debSourcePayloadName), append(replaced, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	check("post-remove", false)
}

func TestNativeUpdateCoordinatorRetainsExactApprovedSourcePreimage(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	root, original := nativeRunningSourceFixture(t, qualificationPackageCLIPath)
	value := original.Executable
	member := nativeUpdateMember{Path: qualificationPackageCLIPath, Kind: "file", Mode: 0750, Size: value.Identity.Size, SHA256: value.SHA256}
	wire, err := json.Marshal([]struct {
		Member   nativeUpdateMember
		Identity apkTransitionIdentity
	}{{member, value.Identity}})
	if err != nil {
		t.Fatal(err)
	}
	plan := &nativeUpdatePreparation{}
	plan.Source.Archive.Members = []nativeUpdateMember{member}
	plan.Original.SourcePayloadSHA256 = apkTransitionDigest(wire)
	directory, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer directory.close()
	for i := 0; i < 2; i++ {
		got, err := retainDEBSourcePayload(t.Context(), root, directory, plan)
		if err != nil || got != value {
			t.Fatal("could not retain and reread the approved v1 payload preimage", err)
		}
	}
	conflict := *plan
	conflict.Original.SourcePayloadSHA256 = apkTransitionDigest([]byte("different source"))
	if _, err := retainDEBSourcePayload(t.Context(), root, directory, &conflict); err == nil {
		t.Fatal("unrelated source commitment reused the fixture")
	}
	newDirectory, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer newDirectory.close()
	if _, err := retainDEBSourcePayload(t.Context(), root, newDirectory, &conflict); err == nil {
		t.Fatal("changed source established a new supplemental witness")
	}
	if _, err := newDirectory.root.Lstat(debSourcePayloadName); !os.IsNotExist(err) {
		t.Fatal("unsatisfied source proof left a published witness", err)
	}
}

func TestNativeUpdateCoordinatorExternalSourceStillVerifiesNamedDPKGBackup(t *testing.T) {
	root, execution, installed, _ := nativeCoordinatorReplacementFixture(t)
	backup := filepath.Join(root, qualificationPackageCLIPath) + ".dpkg-tmp"
	wire, err := readSystemTestFileAt(root, systemFixtureRelative(t, root, backup))
	if err != nil {
		t.Fatal(err)
	}
	coordinatorDirectory := t.TempDir()
	name := filepath.Join(coordinatorDirectory, "external-coordinator")
	if err := writeSystemTestFileAt(coordinatorDirectory, "external-coordinator", wire, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(name, "120") // #nosec G204 -- Fixed arguments and the private copy of the same inert sleep executable.
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	external, err := observeAPKNativeProcess(t.Context(), child.Process.Pid)
	if err != nil || sameDEBInode(external.Executable.Identity, installed.Executable.Identity) {
		t.Fatal("expected a distinct live external coordinator", err)
	}
	check := func(phase string, allowed bool) {
		t.Helper()
		err := verifyNativeUpdateCoordinatorAt(t.Context(), root, execution, external, external, &installed.Executable, phase)
		if (err == nil) != allowed {
			t.Fatalf("external coordinator phase %s expected allowed=%t: %v", phase, allowed, err)
		}
	}
	check("post-remove", true)
	check("pre-install", false)
	check("post-install", false)
	if err := os.Remove(backup); err != nil {
		t.Fatal(err)
	}
	check("post-install", true)
	check("post-remove", false)
}

func TestNativeUpdateCoordinatorRejectsChangedAuthorityAndIdentity(t *testing.T) {
	root, plan, original, current := nativeCoordinatorReplacementFixture(t)
	for _, phase := range []string{"pre-remove", "pre-install", "abort-upgrade", ""} {
		if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, plan, current, original, &original.Executable, phase); err == nil {
			t.Fatal("replacement accepted in phase", phase)
		}
	}
	changes := map[string]func(*nativeUpdateExecution, *apkNativeProcess){
		"format":          func(p *nativeUpdateExecution, _ *apkNativeProcess) { p.Format = packageFormatAPK },
		"source-contract": func(p *nativeUpdateExecution, _ *apkNativeProcess) { p.SourceContract = "historical" },
		"source-fence": func(p *nativeUpdateExecution, _ *apkNativeProcess) {
			p.SourceExecutableFence = nativeHistoricalExecutionFence
		},
		"candidate": func(p *nativeUpdateExecution, _ *apkNativeProcess) {
			p.CandidateCLISHA256 = apkTransitionDigest([]byte("wrong"))
		},
		"pid":    func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.PID++ },
		"parent": func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.ParentPID++ },
		"start":  func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Start++ },
		"inode":  func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Executable.Identity.Inode++ },
		"device": func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Executable.Identity.Device++ },
		"mode":   func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Executable.Identity.Mode ^= 0100 },
		"mtime":  func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Executable.Identity.ModifiedNS++ },
		"length": func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Executable.Identity.Size++ },
		"bytes": func(_ *nativeUpdateExecution, p *apkNativeProcess) {
			p.Executable.SHA256 = apkTransitionDigest([]byte("wrong"))
		},
		"links": func(_ *nativeUpdateExecution, p *apkNativeProcess) { p.Executable.Identity.Links++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			p, c := plan, current
			change(&p, &c)
			if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, p, c, original, &original.Executable, "post-remove"); err == nil {
				t.Fatal("changed authority or process accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := verifyNativeUpdateCoordinatorAt(ctx, root, plan, current, original, &original.Executable, "post-remove"); err == nil {
		t.Fatal("canceled observation accepted")
	}
}

func TestNativeUpdateCoordinatorPreservesAmbiguousNativePaths(t *testing.T) {
	for _, name := range []string{"backup-missing", "backup-symlink", "backup-replaced", "extra-link", "pending-new", "pending-old", "candidate-bytes", "candidate-mode", "ancestor-symlink"} {
		t.Run(name, func(t *testing.T) {
			root, plan, original, current := nativeCoordinatorReplacementFixture(t)
			binary := filepath.Join(root, qualificationPackageCLIPath)
			backup := binary + ".dpkg-tmp"
			switch name {
			case "backup-missing":
				if err := os.Remove(backup); err != nil {
					t.Fatal(err)
				}
			case "backup-symlink":
				if err := os.Rename(backup, backup+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(backup+".saved", backup); err != nil {
					t.Fatal(err)
				}
			case "backup-replaced":
				data, err := os.ReadFile(backup) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(backup, backup+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(backup, data, 0750); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			case "extra-link":
				if err := os.Link(backup, backup+".other"); err != nil {
					t.Fatal(err)
				}
			case "pending-new", "pending-old":
				suffix := ".dpkg-new"
				if name == "pending-old" {
					suffix = ".dpkg-old"
				}
				if err := os.WriteFile(binary+suffix, []byte("independent file"), 0600); err != nil {
					t.Fatal(err)
				}
			case "candidate-bytes":
				if err := os.WriteFile(binary, []byte("changed"), 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "candidate-mode":
				if err := os.Chmod(binary, 0770); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "ancestor-symlink":
				parent := filepath.Dir(binary)
				if err := os.Rename(parent, parent+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(parent+".saved", parent); err != nil {
					t.Fatal(err)
				}
			}
			if err := verifyNativeUpdateCoordinatorAt(t.Context(), root, plan, current, original, &original.Executable, "post-remove"); err == nil {
				t.Fatal("ambiguous native path accepted")
			}
			if name == "pending-new" || name == "pending-old" {
				suffix := ".dpkg-new"
				if name == "pending-old" {
					suffix = ".dpkg-old"
				}
				data, err := os.ReadFile(binary + suffix) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil || string(data) != "independent file" {
					t.Fatal("observation changed independent input", err)
				}
			}
		})
	}
}

func TestNativeUpdateCoreAttestsActualDPKGIntermediateBackup(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("real core preservation requires a root user namespace")
	}
	root, execution, original, current := nativeRetainedProcessReplacementFixture(t, nativeActivationCorePath)
	digest := apkTransitionDigest([]byte("independent unchanged host witness"))
	observation := nativeUpdateObservation{HostSHA256: digest, AdministratorSHA256: digest, PackagesSHA256: digest, ReasonsSHA256: digest, SourcePayloadSHA256: digest, PayloadMetadataSHA256: digest, NativeScriptsSHA256: digest, Core: &original}
	plan := &nativeUpdatePreparation{Format: packageFormatDEB, SourceContract: nativeUpdateProtocol, Mode: "active", Original: observation}
	plan.Candidate.Archive.Members = []nativeUpdateMember{{Path: nativeActivationCorePath, Kind: "file", Mode: 0750, SHA256: execution.CandidateCLISHA256}}
	observed := observation
	observed.Core = &current
	// A generic observation with a distinguishable ctime cannot stand in for
	// the native backup proof. Keep the real process bytes and link count.
	distinct := original
	distinct.Executable.Identity.ChangedNS = (current.Executable.Identity.ChangedNS + 1) % 1e9
	generic := observation
	generic.Core = &distinct
	if err := attestNativeUpdateObservation(generic, observed, "active", true); err == nil {
		t.Fatal("generic active witness admitted the intermediate native backup")
	}
	if err := attestNativeUpdateHookObservationAt(t.Context(), root, plan, observed, "post-remove"); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"pre-remove", "pre-install", "post-install", "abort-upgrade"} {
		if err := attestNativeUpdateHookObservationAt(t.Context(), root, plan, observed, phase); err == nil {
			t.Fatal("intermediate core backup accepted outside post-remove", phase)
		}
	}
	for name, change := range map[string]func(*nativeUpdatePreparation, *nativeUpdateObservation){
		"host": func(_ *nativeUpdatePreparation, o *nativeUpdateObservation) {
			o.HostSHA256 = apkTransitionDigest([]byte("changed"))
		},
		"administrator": func(_ *nativeUpdatePreparation, o *nativeUpdateObservation) {
			o.AdministratorSHA256 = apkTransitionDigest([]byte("changed"))
		},
		"registration": func(_ *nativeUpdatePreparation, o *nativeUpdateObservation) {
			o.PackagesSHA256 = apkTransitionDigest([]byte("changed"))
		},
		"source-contract": func(p *nativeUpdatePreparation, _ *nativeUpdateObservation) {
			p.SourceContract = "historical-4.10.4-deb-noop-upgrade-v1"
		},
		"format":           func(p *nativeUpdatePreparation, _ *nativeUpdateObservation) { p.Format = packageFormatRPM },
		"mode":             func(p *nativeUpdatePreparation, _ *nativeUpdateObservation) { p.Mode = "inactive" },
		"candidate-member": func(p *nativeUpdatePreparation, _ *nativeUpdateObservation) { p.Candidate.Archive.Members = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p, o := *plan, observed
			change(&p, &o)
			if p.SourceContract != nativeUpdateProtocol || p.Format != packageFormatDEB {
				// Exercise the original noncooperative reader with distinct
				// observations, independently of the host clock resolution.
				p.Original = generic
			}
			if err := attestNativeUpdateHookObservationAt(t.Context(), root, &p, o, "post-remove"); err == nil {
				t.Fatal("changed independent core authority was accepted")
			}
		})
	}
}
