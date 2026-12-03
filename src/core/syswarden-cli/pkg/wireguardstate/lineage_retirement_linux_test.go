//go:build linux

package wireguardstate

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func lineageRetirementFixture(t *testing.T, manager string, predecessor bool) (string, uint32, uint32, map[string][]byte) {
	t.Helper()
	var root string
	var uid, gid uint32
	var contents map[string][]byte
	if predecessor {
		root, uid, gid = migrationFixture(t)
		old, err := InspectLegacyMigration(root, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		if err := BeginLegacyMigration(root, old, exactTestServerConfiguration(), uid, gid); err != nil {
			t.Fatal(err)
		}
		old, err = InspectLegacyMigration(root, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		if err := ContinueLegacyMigration(root, old, exactTestServerConfiguration(), uid, gid); err != nil {
			t.Fatal(err)
		}
		contents = testOwnedContents()
		contents[ServerConfigurationPath] = exactTestServerConfiguration()
	} else {
		root, uid, gid, _, contents = ownedPolicyFixture(t, manager == "openrc")
	}
	files := legacyTestFiles(t, root)
	for _, path := range []string{"etc/systemd/system", "etc/conf.d", "etc/init.d"} {
		if err := files.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	source, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if manager == "systemd" {
		if err := BeginSystemdPolicyFence(root, source, strings.Repeat("a", 64), uid, gid); err != nil {
			t.Fatal(err)
		}
		s := requireSystemdPolicyFence(t, root, uid, gid)
		if err := ContinueSystemdPolicyFence(root, s, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if manager == "openrc" {
		if err := BeginOpenRCPolicyFence(root, source, strings.Repeat("a", 64), uid, gid); err != nil {
			t.Fatal(err)
		}
		s, err := InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		if err := ContinueOpenRCPolicyFence(root, s, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := BeginPolicyTransition(root, source, uid, gid); err != nil {
		t.Fatal(err)
	}
	pending, err := InspectPolicyTransition(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := ContinuePolicyTransition(root, pending, uid, gid); err != nil {
		t.Fatal(err)
	}
	committed, err := InspectPolicyTransition(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if manager == "systemd" {
		if err := RetireSystemdPolicyFence(root, requireSystemdPolicyFence(t, root, uid, gid), committed, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if manager == "openrc" {
		s, err := InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		if err := RetireOpenRCPolicyFence(root, s, committed, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := FinalizePolicyTransition(root, committed, uid, gid); err != nil {
		t.Fatal(err)
	}
	if ok, err := PrepareRemoval(root, uid, gid); err != nil || !ok {
		t.Fatal("ordinary removal preparation", err)
	}
	if _, err := InspectLineageRetirement(root, uid, gid); err == nil {
		t.Fatal("archival accepted unacknowledged ordinary removal debt")
	}
	if ok, err := FinalizeRemoval(root, uid, gid); err != nil || !ok {
		t.Fatal("ordinary removal finalization", err)
	}
	return root, uid, gid, contents
}
func lineageTestFinish(t *testing.T, root string, uid, gid uint32) LineageRetirementSnapshot {
	t.Helper()
	guard := func() error { return nil }
	state, err := InspectLineageRetirement(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if state.State == "ready" {
		state, err = BeginLineageRetirementGuarded(root, state, strings.Repeat("b", 64), uid, gid, guard)
		if err != nil {
			t.Fatal(err)
		}
	}
	for count := 0; state.State != "complete"; count++ {
		if count >= 64 {
			t.Fatal("lineage phase bound exceeded")
		}
		state, err = ContinueLineageRetirementGuarded(root, state, uid, gid, guard)
		if err != nil {
			t.Fatal(err)
		}
	}
	return state
}
func TestLineageRetirementPreservesWholeGraphAndAllowsFreshPublication(t *testing.T) {
	for _, variant := range []struct {
		manager     string
		predecessor bool
	}{{"", false}, {"systemd", false}, {"openrc", false}, {"systemd", true}} {
		t.Run(variant.manager+"-predecessor-"+strconv.FormatBool(variant.predecessor), func(t *testing.T) {
			root, uid, gid, contents := lineageRetirementFixture(t, variant.manager, variant.predecessor)
			ready, err := InspectLineageRetirement(root, uid, gid)
			if err != nil || ready.State != "ready" || ready.ServiceManager != variant.manager {
				t.Fatal("ready", err)
			}
			if _, err := StageOwnedArtifacts(root, contents, uid, gid); err == nil {
				t.Fatal("fresh publication bypassed live retained lineage")
			}
			complete := lineageTestFinish(t, root, uid, gid)
			if len(complete.Records) != len(ready.Records) || complete.GraphSHA256 != ready.GraphSHA256 {
				t.Fatal("retirement changed reviewed graph")
			}
			for index, record := range complete.Records {
				actual, _, err := captureLogical(root, record.ArchivePath, uid, gid, maximumOwnedArtifactBytes)
				if err != nil || !sameArtifact(actual, policyArtifactAt(ready.Records[index].Original, record.ArchivePath)) {
					t.Fatal("retirement lost original bytes/inode/UUID", err)
				}
				if present, err := inventoryLogicalExists(root, record.Original.Path); err != nil || present {
					t.Fatal("active original slot remains", err)
				}
			}
			if err := RefusePendingPolicyTransition(root); err != nil {
				t.Fatal("completed inert history blocked ordinary admission", err)
			}
			before := observeOwnedPolicyFiles(t, root)
			again, err := ContinueLineageRetirementGuarded(root, complete, uid, gid, func() error { return nil })
			if err != nil || !reflect.DeepEqual(again, complete) || !reflect.DeepEqual(before, observeOwnedPolicyFiles(t, root)) {
				t.Fatal("completed resync changed evidence", err)
			}
			publication, err := StageOwnedArtifacts(root, contents, uid, gid)
			if err != nil {
				t.Fatal("retired closed graph blocked fresh publication", err)
			}
			if err := publication.Publish(); err != nil {
				t.Fatal(err)
			}
			if err := RefusePendingLineageRetirement(root); err != nil {
				t.Fatal("archive admission interpreted fresh live files as old originals", err)
			}
			if _, err := InspectLineageRetirement(root, uid, gid); err == nil {
				t.Fatal("explicit archival review accepted a new live generation")
			}
			if err := publication.Rollback(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func lineageMutationBoundary(point string) bool {
	for _, prefix := range []string{"published:", "durable:", "directory-created:", "directory-durable:", "before-rename:", "renamed:", "rename-durable:"} {
		if strings.HasPrefix(point, prefix) {
			return true
		}
	}
	return false
}
func TestLineageRetirementCrashProcessHelper(t *testing.T) {
	value := os.Getenv("SYSWARDEN_TEST_LINEAGE_CRASH")
	if value == "" {
		t.Skip("isolated lineage subprocess only")
	}
	stop, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(".lineage-test-only")
	if err != nil || string(marker) != "isolated lineage retirement fixture\n" {
		t.Fatal("refusing lineage helper outside its marked fixture")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := wireGuardStateTestIdentity(t)
	count := 0
	lineageRetirementFault = func(point string) error {
		if lineageMutationBoundary(point) {
			count++
			if count == stop {
				os.Exit(73)
			}
		}
		return nil
	}
	lineageTestFinish(t, root, uid, gid)
	t.Fatal("selected interruption was not reached")
}
func TestLineageRetirementAbruptExitPreservesEveryPublicationAndRename(t *testing.T) {
	root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
	count := 0
	prior := lineageRetirementFault
	lineageRetirementFault = func(point string) error {
		if lineageMutationBoundary(point) {
			count++
		}
		return nil
	}
	lineageTestFinish(t, root, uid, gid)
	lineageRetirementFault = prior
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for stop := 1; stop <= count; stop++ {
		t.Run(strconv.Itoa(stop), func(t *testing.T) {
			root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
			ready, err := InspectLineageRetirement(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			files := legacyTestFiles(t, root)
			if err := files.WriteFile(".lineage-test-only", []byte("isolated lineage retirement fixture\n"), 0600); err != nil {
				t.Fatal(err)
			}
			command := exec.Command(binary, "-test.run=^TestLineageRetirementCrashProcessHelper$") // #nosec G204 -- current test executable in an isolated marked fixture
			command.Dir = root
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_LINEAGE_CRASH="+strconv.Itoa(stop))
			output, err := command.CombinedOutput()
			var exited *exec.ExitError
			if !errors.As(err, &exited) || exited.ExitCode() != 73 {
				t.Fatalf("interruption not reached: %v %s", err, output)
			}
			pending, err := InspectLineageRetirement(root, uid, gid)
			if err != nil {
				t.Fatal("interrupted state is not inspectable", err)
			}
			if pending.State != "complete" && RefusePendingPolicyTransition(root) == nil {
				t.Fatal("partial capsule lost ordinary lifecycle fence")
			}
			complete := lineageTestFinish(t, root, uid, gid)
			for index, record := range complete.Records {
				actual, _, err := captureLogical(root, record.ArchivePath, uid, gid, maximumOwnedArtifactBytes)
				if err != nil || !sameArtifact(actual, policyArtifactAt(ready.Records[index].Original, record.ArchivePath)) {
					t.Fatal("crash recovery lost original identity", err)
				}
			}
		})
	}
}
func TestLineageRetirementRefusesStaleAndAmbiguousCustodyWithoutMutation(t *testing.T) {
	for _, kind := range []string{"stale", "bytes", "hardlink", "symlink", "orphan", "directory", "uuid", "wrong-graph"} {
		t.Run(kind, func(t *testing.T) {
			root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
			ready, err := InspectLineageRetirement(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			state, err := BeginLineageRetirementGuarded(root, ready, strings.Repeat("c", 64), uid, gid, func() error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(root, strings.TrimPrefix(state.Records[1].Original.Path, "/"))
			files := legacyTestFiles(t, root)
			switch kind {
			case "stale":
				state = ready
			case "bytes":
				if err := os.WriteFile(target, []byte("changed private evidence\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(target, target+".administrator"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(target, target+".administrator"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target+".administrator", target); err != nil {
					t.Fatal(err)
				}
			case "orphan":
				if err := files.MkdirAll("etc/wireguard/"+LineageRetirementArchiveDirectoryName+"/unbound", 0700); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := files.Rename("etc/wireguard", "etc/wireguard-original"); err != nil {
					t.Fatal(err)
				}
				if err := files.MkdirAll("etc/wireguard", 0700); err != nil {
					t.Fatal(err)
				}
			case "uuid":
				state.Records[0].Original.FilesystemUUID = "00000000-0000-0000-0000-000000000001"
			case "wrong-graph":
				state.GraphSHA256 = strings.Repeat("f", 64)
			}
			before := observeOwnedPolicyFiles(t, root)
			if _, err := ContinueLineageRetirementGuarded(root, state, uid, gid, func() error { return nil }); err == nil {
				t.Fatal("unsafe custody accepted")
			}
			if !reflect.DeepEqual(before, observeOwnedPolicyFiles(t, root)) {
				t.Fatal("refusal changed retained evidence")
			}
		})
	}
}
func TestLineageRetirementGuardAndDurabilityFailuresRetainRecovery(t *testing.T) {
	for _, kind := range []string{"host-after-review", "source-after-review", "file-sync", "completion-directory-sync"} {
		t.Run(kind, func(t *testing.T) {
			root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
			state, err := InspectLineageRetirement(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			state, err = BeginLineageRetirementGuarded(root, state, strings.Repeat("d", 64), uid, gid, func() error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			sentinel := errors.New("injected custody loss")
			guard := func() error { return nil }
			priorSync := lineageRetirementSync
			priorFault := lineageRetirementFault
			t.Cleanup(func() { lineageRetirementSync = priorSync; lineageRetirementFault = priorFault })
			switch kind {
			case "host-after-review":
				guard = func() error { return sentinel }
			case "source-after-review":
				calls := 0
				guard = func() error {
					calls++
					if calls == 2 {
						path := filepath.Join(root, strings.TrimPrefix(state.Records[1].Original.Path, "/"))
						if err := os.WriteFile(path, []byte("changed after review\n"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return nil
				}
			case "file-sync":
				lineageRetirementSync = func(*os.File) error { return unix.EIO }
			case "completion-directory-sync":
				lineageRetirementFault = func(point string) error {
					if strings.HasPrefix(point, "published:") && strings.HasSuffix(point, "/complete.json") {
						lineageRetirementSync = func(*os.File) error { return unix.EIO }
					}
					return nil
				}
			}
			hit := false
			for count := 0; count < 64; count++ {
				next, e := ContinueLineageRetirementGuarded(root, state, uid, gid, guard)
				if e != nil {
					hit = true
					break
				}
				state = next
				if state.State == "complete" {
					break
				}
			}
			if !hit {
				t.Fatal("failure boundary was not reached")
			}
			lineageRetirementSync = priorSync
			lineageRetirementFault = priorFault
			if kind != "source-after-review" {
				complete := lineageTestFinish(t, root, uid, gid)
				if complete.State != "complete" {
					t.Fatal("explicit continuation failed")
				}
			}
		})
	}
}
func TestLineageRetirementAbsentIsReadOnly(t *testing.T) {
	root, uid, gid := prepareStateRoot(t)
	before := observeOwnedPolicyFiles(t, root)
	state, err := InspectLineageRetirement(root, uid, gid)
	if err != nil || state.State != "absent" {
		t.Fatal(err)
	}
	if err := RefusePendingLineageRetirement(root); err != nil {
		t.Fatal(err)
	}
	if _, err := BeginLineageRetirementGuarded(root, state, strings.Repeat("a", 64), uid, gid, func() error { return nil }); err == nil {
		t.Fatal("absent history became authority")
	}
	if !reflect.DeepEqual(before, observeOwnedPolicyFiles(t, root)) {
		t.Fatal("absent inspection mutated filesystem")
	}
}

func TestLineageRetirementKeepsOlderCapsuleDuringNextOwnedGeneration(t *testing.T) {
	root, uid, gid, contents := lineageRetirementFixture(t, "", false)
	first := lineageTestFinish(t, root, uid, gid)
	prior := make(map[string]Artifact)
	for _, record := range first.Records {
		actual, _, err := captureLogical(root, record.ArchivePath, uid, gid, maximumOwnedArtifactBytes)
		if err != nil {
			t.Fatal(err)
		}
		prior[record.ArchivePath] = actual
	}
	for _, record := range []*Artifact{first.Intent, first.Completion} {
		prior[record.Path] = *record
	}
	files := legacyTestFiles(t, root)
	if err := files.WriteFile("etc/wireguard/administrator.conf", []byte("independent administrator configuration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	administrator, _, err := captureLogical(root, "/etc/wireguard/administrator.conf", uid, gid, maximumOwnedArtifactBytes)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := StageOwnedArtifacts(root, contents, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := publication.Publish(); err != nil {
		t.Fatal(err)
	}
	manifest, err := CaptureManifest(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := publication.StageManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := staged.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := publication.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAndVerify(root, uid, gid); err != nil {
		t.Fatal("older capsule blocked verified new ownership", err)
	}
	source, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := BeginPolicyTransition(root, source, uid, gid); err != nil {
		t.Fatal(err)
	}
	pending, err := InspectPolicyTransition(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := ContinuePolicyTransition(root, pending, uid, gid); err != nil {
		t.Fatal(err)
	}
	committed, err := InspectPolicyTransition(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := FinalizePolicyTransition(root, committed, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := RemoveOwnedArtifacts(root, uid, gid); err != nil {
		t.Fatal(err)
	}
	second := lineageTestFinish(t, root, uid, gid)
	if second.Generation != 2 || len(second.CompletedCapsules) != 1 || second.CompletedCapsules[0].GraphSHA256 != first.GraphSHA256 || second.GraphSHA256 == first.GraphSHA256 {
		t.Fatal("new generation did not append to exact previous capsule")
	}
	for path, original := range prior {
		actual, _, err := captureLogical(root, path, uid, gid, maximumOwnedArtifactBytes)
		if err != nil || !sameArtifact(actual, original) {
			t.Fatal("new generation rewrote older archival proof", err)
		}
	}
	actual, _, err := captureLogical(root, administrator.Path, uid, gid, maximumOwnedArtifactBytes)
	if err != nil || !sameArtifact(actual, administrator) {
		t.Fatal("retirement damaged unrelated administrator file", err)
	}
}

func TestLineageRetirementRefusesOversizedGenerationInventory(t *testing.T) {
	root, uid, gid := prepareStateRoot(t)
	files := legacyTestFiles(t, root)
	for index := 0; index <= MaxLineageRetirementGenerations; index++ {
		path := "etc/wireguard/" + LineageRetirementArchiveDirectoryName + "/unbound-" + strconv.Itoa(index)
		if err := files.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	before := observeOwnedPolicyFiles(t, root)
	if _, err := InspectLineageRetirement(root, uid, gid); err == nil || !strings.Contains(err.Error(), "bound") {
		t.Fatal("oversized inventory was not bounded", err)
	}
	if err := RefusePendingLineageRetirement(root); err == nil {
		t.Fatal("oversized history passed fresh admission")
	}
	if !reflect.DeepEqual(before, observeOwnedPolicyFiles(t, root)) {
		t.Fatal("oversized inventory refusal changed evidence")
	}
}

func TestLineageRetirementPreviousCapsulesKeepPersistentFilesystemAuthority(t *testing.T) {
	uid, gid := wireGuardStateTestIdentity(t)
	original := Artifact{Path: "/fixed/capsule/intent.json", SHA256: strings.Repeat("a", 64), Mode: 0600, UID: uid, GID: gid, NLink: 1, Device: 17, Inode: 23, FilesystemUUID: "1234567890abcdef1234567890abcdef"}
	prior := []LineageRetirementCapsule{{Generation: 1, GraphSHA256: strings.Repeat("b", 64), Directory: "/fixed/capsule", Intent: original, Completion: policyArtifactAt(original, "/fixed/capsule/complete.json")}}
	for _, kind := range []string{"renumbered", "different-uuid", "missing-uuid", "different-inode", "different-bytes", "different-generation", "different-path"} {
		t.Run(kind, func(t *testing.T) {
			actual := append([]LineageRetirementCapsule(nil), prior...)
			actual[0].Intent.Device = 91
			actual[0].Completion.Device = 91
			switch kind {
			case "different-uuid":
				actual[0].Intent.FilesystemUUID = "abcdef1234567890abcdef1234567890"
			case "missing-uuid":
				actual[0].Intent.FilesystemUUID = ""
			case "different-inode":
				actual[0].Intent.Inode++
			case "different-bytes":
				actual[0].Completion.SHA256 = strings.Repeat("c", 64)
			case "different-generation":
				actual[0].Generation++
			case "different-path":
				actual[0].Directory = "/different/capsule"
			}
			if got := lineageSameCapsules(actual, prior); got != (kind == "renumbered") {
				t.Fatal("previous capsule authority comparison", kind, got)
			}
		})
	}
	legacy := append([]LineageRetirementCapsule(nil), prior...)
	legacy[0].Intent.FilesystemUUID = ""
	legacy[0].Completion.FilesystemUUID = ""
	moved := append([]LineageRetirementCapsule(nil), legacy...)
	moved[0].Intent.Device++
	if lineageSameCapsules(moved, legacy) {
		t.Fatal("legacy capsule acquired missing persistent identity")
	}
}

func TestLineageRetirementMalformedIntentCannotSelectAnotherPath(t *testing.T) {
	root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
	current, err := lineageInspect(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	current.intent.ApprovalSHA256 = strings.Repeat("a", 64)
	current.intent.GraphSHA256 = "../../administrator"
	wire, err := policyCanonical(current.intent)
	if err != nil {
		t.Fatal(err)
	}
	files := legacyTestFiles(t, root)
	if err := files.WriteFile(strings.TrimPrefix(LineageRetirementIntentPath, "/"), wire, 0600); err != nil {
		t.Fatal(err)
	}
	before := observeOwnedPolicyFiles(t, root)
	if _, err := InspectLineageRetirement(root, uid, gid); err == nil || !strings.Contains(err.Error(), "invalid or discontinuous") {
		t.Fatal("malformed selector reached capsule lookup", err)
	}
	if !reflect.DeepEqual(before, observeOwnedPolicyFiles(t, root)) {
		t.Fatal("malformed selection changed retained bytes")
	}
}

func TestLineageRetirementHostLossDuringSynchronizationPreventsPublication(t *testing.T) {
	root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
	ready, err := InspectLineageRetirement(root, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	state, err := BeginLineageRetirementGuarded(root, ready, strings.Repeat("e", 64), uid, gid, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	before := observeOwnedPolicyFiles(t, root)
	lost := false
	sentinel := errors.New("native custody lost during read-only synchronization")
	guard := func() error {
		if lost {
			return sentinel
		}
		return nil
	}
	prior := lineageRetirementSync
	t.Cleanup(func() { lineageRetirementSync = prior })
	lineageRetirementSync = func(file *os.File) error {
		lost = true
		return file.Sync()
	}
	if _, err := ContinueLineageRetirementGuarded(root, state, uid, gid, guard); !errors.Is(err, sentinel) {
		t.Fatal("late native custody loss did not refuse continuation", err)
	}
	if !lost {
		t.Fatal("synchronization boundary was not reached")
	}
	observed, err := InspectLineageRetirement(root, uid, gid)
	if err != nil || !reflect.DeepEqual(observed, state) || !reflect.DeepEqual(before, observeOwnedPolicyFiles(t, root)) {
		t.Fatal("failed final native observation permitted archival publication", err)
	}
	lineageRetirementSync = prior
	if completed := lineageTestFinish(t, root, uid, gid); completed.State != "complete" {
		t.Fatal("fresh review could not complete retained evidence")
	}
}

func TestLineageRetirementFilesystemDriftDuringSynchronizationPreventsPublication(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(strconv.FormatBool(replacement), func(t *testing.T) {
			root, uid, gid, _ := lineageRetirementFixture(t, "systemd", false)
			ready, err := InspectLineageRetirement(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			state, err := BeginLineageRetirementGuarded(root, ready, strings.Repeat("e", 64), uid, gid, func() error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, strings.TrimPrefix(state.Records[1].Original.Path, "/"))
			original, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			changed := false
			prior := lineageRetirementSync
			t.Cleanup(func() { lineageRetirementSync = prior })
			lineageRetirementSync = func(file *os.File) error {
				if !changed {
					changed = true
					content := []byte("changed during read-only synchronization\n")
					if replacement {
						if err := os.Rename(path, path+".private-test-retained"); err != nil {
							return err
						}
						content = original
					}
					if err := os.WriteFile(path, content, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						return err
					}
				}
				return file.Sync()
			}
			if _, err := ContinueLineageRetirementGuarded(root, state, uid, gid, func() error { return nil }); err == nil || !changed {
				t.Fatal("changed filesystem identity or bytes admitted publication", err)
			}
			for _, directory := range state.Directories {
				if !directory.Present {
					if present, err := inventoryLogicalExists(root, directory.Path); err != nil || present {
						t.Fatal("refused synchronization created an archive directory", err)
					}
				}
			}
			for _, record := range state.Records {
				if present, err := inventoryLogicalExists(root, record.Original.Path); err != nil || !present {
					t.Fatal("refused synchronization moved an original record", err)
				}
			}
			retained, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			want := []byte("changed during read-only synchronization\n")
			if replacement {
				want = original
			}
			if err != nil || string(retained) != string(want) {
				t.Fatal("refusal replaced observed drift instead of preserving it", err)
			}
		})
	}
}
