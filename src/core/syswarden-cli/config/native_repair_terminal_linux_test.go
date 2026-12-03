//go:build linux

package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type nativeRepairDebtFixture struct {
	root    *os.Root
	path    string
	digest  string
	plan    nativeRepairDebtExecution
	records map[string][]byte
}

func (fixture *nativeRepairDebtFixture) write(t *testing.T, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	fixture.raw(t, name, append(raw, '\n'))
}
func (fixture *nativeRepairDebtFixture) raw(t *testing.T, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(fixture.path, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
	fixture.records[name] = raw
}
func (fixture *nativeRepairDebtFixture) mutate(t *testing.T, name string, value any, change func()) {
	t.Helper()
	if err := json.Unmarshal(fixture.records[name], value); err != nil {
		t.Fatal(err)
	}
	change()
	fixture.write(t, name, value)
}
func (fixture *nativeRepairDebtFixture) seal(t *testing.T) {
	t.Helper()
	records := map[string]string{}
	for _, name := range nativeRepairDebtRecords(nativeRepairDebtPhases(fixture.plan.Source.DEBRemovalPolicy != "")) {
		records[name] = nativeDebtDigest(fixture.records[name])
	}
	fixture.write(t, "terminal-closed.json", nativeRepairDebtClosure{"syswarden-native-repair-closed/v1", nativeRepairDebtOperation, fixture.digest, fixture.plan.Source.Mode, true, records})
}
func (fixture *nativeRepairDebtFixture) inspect(t *testing.T, ctx context.Context) error {
	t.Helper()
	return inspectNativeRepairPositiveDebtRecords(ctx, fixture.root, fixture.digest, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
}

func newNativeRepairDebtFixture(t *testing.T, active bool) *nativeRepairDebtFixture {
	return newNativeRepairDebtFixtureAt(t, active, "", "")
}
func newNativeRepairDebtFixtureAt(t *testing.T, active bool, preparationDigest, directory string) *nativeRepairDebtFixture {
	return newNativeRepairDebtProfileFixture(t, active, preparationDigest, directory, false)
}

const nativeRepairDebtTestPolicy = "pre-invoke=if test ! -e /opt/syswarden/bin/syswarden-cli && test ! -L /opt/syswarden/bin/syswarden-cli; then :; else /opt/syswarden/bin/syswarden-cli internal-native-removal-admission; fi\n" +
	"post-invoke=case ${DPKG_HOOK_ACTION-} in remove|purge) " +
	"cd /var/backups/syswarden-deb-removal-v1 2>/dev/null || exit 0; " +
	"read -r boot </proc/sys/kernel/random/boot_id || exit 1; " +
	"ticks=$(/usr/bin/awk '{sub(/^.*\\) /,\"\"); print $20}' /proc/$PPID/stat) || exit 1; " +
	"test -f \"native-$PPID-$boot-$ticks\" || exit 0; " +
	"exec /usr/bin/env -i DPKG_HOOK_ACTION=\"$DPKG_HOOK_ACTION\" /usr/bin/perl -Tf -e ' " +
	"use Fcntl qw(:DEFAULT F_SETLEASE F_GETLEASE F_RDLCK); " +
	"$ENV{PATH}=\"/usr/bin:/bin\"; " +
	"alarm 20; " +
	"$SIG{IO}=\"DEFAULT\"; " +
	"sysopen(STDIN,\"finisher\",O_RDONLY|O_NONBLOCK|O_NOFOLLOW) or die; " +
	"my @s=stat STDIN; " +
	"die unless @s && $s[2]==0100500 && $s[3]==1 && !$s[4] && !$s[5] && $s[7]<=134217728; " +
	"fcntl(STDIN,F_SETLEASE,F_RDLCK) or die; " +
	"die unless qx(/usr/bin/sha256sum) eq \"@CLI_SHA256@  -\\n\" && $?==0; " +
	"my $lease=fcntl(STDIN,F_GETLEASE,0); " +
	"die unless defined $lease && $lease==F_RDLCK; " +
	"alarm 0; " +
	"exec {\"/proc/self/fd/0\"} \"syswarden-cli\",\"internal-native-removal-finish\"; " +
	"die; " +
	"';; esac\n"

func nativeRepairDebtTestPostInvoke(source *nativeRepairDebtSource) {
	source.DEBRemovalPolicy = strings.Replace(nativeRepairDebtTestPolicy, "@CLI_SHA256@", source.Tool.Executable.SHA256, 1)
	archive := &source.Origin.Artifact.Archive
	archive.Scripts = append(archive.Scripts[:1:1], archive.Scripts[2:]...)
	member := nativeRepairDebtMember{Path: "etc/dpkg/dpkg.cfg.d/70-syswarden-removal-admission", Kind: "file", Mode: 0644, Size: int64(len(source.DEBRemovalPolicy)), SHA256: nativeDebtDigest([]byte(source.DEBRemovalPolicy))}
	archive.Members = append([]nativeRepairDebtMember{member}, archive.Members...)
}

func newNativeRepairDebtProfileFixture(t *testing.T, active bool, preparationDigest, directory string, postInvoke bool) *nativeRepairDebtFixture {
	return newNativeRepairReceiptFixture(t, active, preparationDigest, directory, postInvoke, false)
}

func newNativeRepairReceiptFixture(t *testing.T, active bool, preparationDigest, directory string, postInvoke, hasReceipt bool) *nativeRepairDebtFixture {
	t.Helper()
	if directory == "" {
		directory = t.TempDir()
	} else if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	fixture := &nativeRepairDebtFixture{root: root, path: directory, records: map[string][]byte{}}
	helperRaw := []byte("authenticated exact repair helper fixture\n")
	if err := os.WriteFile(filepath.Join(directory, "repair-helper"), helperRaw, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	helperInfo, err := root.Stat("repair-helper")
	if err != nil {
		t.Fatal(err)
	}
	status := helperInfo.Sys().(*syscall.Stat_t)
	helper := nativeDebtRuntimeFile{SHA256: nativeDebtDigest(helperRaw), Identity: nativeDebtFileIdentity{status.Dev, status.Ino, status.Mode, 0, 0, status.Nlink, status.Size, status.Mtim.Sec, status.Mtim.Nsec, status.Ctim.Sec, status.Ctim.Nsec}}
	sum := strings.Repeat("a", 64)
	toolFile := nativeDebtRuntimeFile{SHA256: helper.SHA256, Identity: nativeDebtFileIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFREG | 0750, Links: 1, Size: int64(len(helperRaw))}}
	tool := nativeDebtFenceProcess{PID: 42, ParentPID: 1, Start: 10, Executable: toolFile}
	core := nativeDebtFenceProcess{PID: 43, ParentPID: 1, Start: 11, Executable: nativeDebtRuntimeFile{SHA256: strings.Repeat("c", 64), Identity: nativeDebtFileIdentity{Device: 1, Inode: 3, Mode: syscall.S_IFREG | 0750, Links: 1, Size: 11}}}
	observation := nativeRepairDebtObservation{HostSHA256: sum, AdministratorSHA256: sum, PackagesSHA256: sum, ReasonsSHA256: sum, SourcePayloadSHA256: sum, PayloadMetadataSHA256: sum, NativeScriptsSHA256: sum}
	mode := "inactive"
	if active {
		mode, observation.Core = "active", &core
	}
	artifact := nativeRepairDebtArtifact{Version: "v5.00.1", ManifestSHA256: sum, SignatureSHA256: sum}
	artifact.Artifact.PackageName, artifact.Artifact.OS, artifact.Artifact.Architecture, artifact.Artifact.Format = "syswarden-base", "linux", "amd64", "deb"
	artifact.Artifact.Filename, artifact.Artifact.Size, artifact.Artifact.SHA256 = "syswarden-base_5.00.1_amd64.deb", 4096, sum
	artifact.Archive.MetadataSHA256, artifact.Archive.DependenciesSHA256 = sum, sum
	artifact.Archive.Members = []nativeRepairDebtMember{{Path: "opt/syswarden/bin/syswarden-cli", Kind: "file", Mode: 0750, Size: int64(len(helperRaw)), SHA256: helper.SHA256}, {Path: "opt/syswarden/bin/syswarden-core", Kind: "file", Mode: 0750, Size: 11, SHA256: core.Executable.SHA256}}
	for _, name := range []string{"postinst", "postrm", "preinst", "prerm"} {
		artifact.Archive.Scripts = append(artifact.Archive.Scripts, nativeRepairDebtScript{name, 128, sum})
	}
	source := nativeRepairDebtSource{Schema: "syswarden-native-repair-source/v1", Operation: nativeRepairDebtOperation, Mode: mode, PackageName: "syswarden-base", Format: "deb", Origin: nativeRepairDebtOrigin{"syswarden-native-repair-update-origin/v1", sum, sum, sum, artifact}, Tool: tool, Observation: observation}
	manager := nativeDebtRuntimeFile{SHA256: strings.Repeat("d", 64), Identity: nativeDebtFileIdentity{Device: 1, Inode: 4, Mode: syscall.S_IFREG | 0755, Links: 1, Size: 100}}
	schema := "syswarden-native-repair-execution/v1"
	if hasReceipt {
		schema = DEBRepairReceiptExecutionSchema
	}
	fixture.plan = nativeRepairDebtExecution{Schema: schema, Operation: nativeRepairDebtOperation, PreparationSHA256: sum, Source: source, Registration: nativeRepairDebtRegistration{"syswarden-base", "install", "ok", "installed", "5.00.1", "amd64"}, NativeManager: manager, ActivationAuthorityUnchanged: true}
	if postInvoke {
		nativeRepairDebtTestPostInvoke(&fixture.plan.Source)
	}
	if preparationDigest != "" {
		fixture.plan.PreparationSHA256 = preparationDigest
	}
	fixture.write(t, "execution-plan.json", fixture.plan)
	fixture.digest = nativeDebtDigest(fixture.records["execution-plan.json"])
	fixture.write(t, "execution-approval.json", nativeRepairDebtApproval{"syswarden-native-repair-approval/v1", fixture.digest, nativeRepairDebtPurpose})
	coordinator := tool
	coordinator.PID, coordinator.ParentPID, coordinator.Start = 45, 44, 12
	gate := nativeRepairDebtGate(fixture.digest)
	armed := nativeRepairDebtArmed{Schema: "syswarden-native-repair-handoff/v1", ExecutionSHA256: fixture.digest, ApprovalSHA256: nativeDebtDigest(fixture.records["execution-approval.json"]), Coordinator: coordinator, Helper: helper, Dispatcher: apkDebtTransitionHostEntry{Path: "active-hook", Identity: nativeDebtFileIdentity{Device: 1, Inode: 5, Mode: syscall.S_IFREG | 0700, Links: 1, Size: int64(len(gate))}, Content: gate}, Socket: nativeDebtFileIdentity{Device: 1, Inode: 6, Mode: syscall.S_IFSOCK | 0600, Links: 1}}
	if hasReceipt {
		fixture.write(t, "armed.json", struct {
			nativeRepairDebtArmed
			ArchiveDescriptor int `json:"archive_descriptor"`
		}{armed, 7})
	} else {
		fixture.write(t, "armed.json", armed)
	}
	native := nativeDebtFenceProcess{PID: 50, ParentPID: coordinator.PID, Start: 13, Executable: manager}
	fixture.write(t, "native-started.json", nativeRepairDebtStarted{"syswarden-native-repair-started/v1", fixture.digest, native})
	armedDigest := nativeDebtDigest(fixture.records["armed.json"])
	previous := armedDigest
	var post *DEBRepairGenerationReceipt
	for index, phase := range nativeRepairDebtPhases(postInvoke) {
		if hasReceipt && phase == "post-install" {
			post = &DEBRepairGenerationReceipt{ArchiveSHA256: fixture.plan.Source.Origin.Artifact.Artifact.SHA256, InventorySHA256: strings.Repeat("c", 64), CLIGenerationSHA256: strings.Repeat("d", 64)}
		}
		name := "native-hook-" + phase + ".json"
		fixture.write(t, name, nativeRepairDebtAcknowledgment{"syswarden-native-repair-acknowledgment/v1", fixture.digest, armedDigest, index + 1, phase, previous, native, nativeDebtFenceProcess{PID: 51 + index, ParentPID: native.PID, Start: uint64(14 + index), Executable: helper}, post})
		previous = nativeDebtDigest(fixture.records[name])
	}
	fixture.raw(t, "native-output.log", []byte("exact positive native result fixture\n"))
	fixture.write(t, "native-result.json", nativeRepairDebtResult{"syswarden-native-repair-result/v1", fixture.digest, native, 0, true, nativeDebtDigest(fixture.records["native-output.log"]), previous, post})
	if active {
		current := core
		current.Executable.Identity.Links = 0
		current.Executable.Identity.ChangedSec++
		observation.Core = &current
	}
	observation.SourcePayloadSHA256 = strings.Repeat("b", 64)
	fixture.write(t, "observed.json", observation)
	fixture.write(t, "registration.json", fixture.plan.Registration)
	fixture.write(t, "resources-closed.json", nativeRepairDebtResources{"syswarden-native-repair-resources-closed/v1", fixture.digest, true, true, true})
	fixture.seal(t)
	return fixture
}

func TestNativeRepairDebtCandidateConsumerRequiresSemanticClosure(t *testing.T) {
	for _, state := range []string{"inactive", "active", "update-approval", "approval-purpose", "callback-order", "callback-chain", "callback-native", "callback-helper", "result-exit", "result-incomplete", "result-native", "result-last-ack", "result-output", "configuration", "host-protection", "reasons-holds", "packages", "scripts", "payload-metadata", "core-restart", "core-image", "core-inode", "core-mtime", "core-hardlink", "registration-state", "registration-error", "registration-selection", "registration-version", "manager-generation", "dispatcher-content", "socket-type", "resources", "helper-bytes", "extra-marker", "surviving-socket", "missing-record", "noncanonical", "closed-operation", "closed-record-count", "cancelled", "nil-context"} {
		t.Run(state, func(t *testing.T) {
			fixture := newNativeRepairDebtFixture(t, state != "inactive")
			if err := fixture.inspect(t, t.Context()); err != nil {
				t.Fatal("positive fixture rejected", err)
			}
			changed := strings.Repeat("e", 64)
			switch state {
			case "update-approval", "approval-purpose":
				var value nativeRepairDebtApproval
				fixture.mutate(t, "execution-approval.json", &value, func() {
					if state == "update-approval" {
						value.Schema = "syswarden-native-update-approval/v1"
					} else {
						value.Purpose = "explicit-native-payload-execution"
					}
				})
			case "callback-order", "callback-chain", "callback-native", "callback-helper":
				var value nativeRepairDebtAcknowledgment
				fixture.mutate(t, "native-hook-post-install.json", &value, func() {
					switch state {
					case "callback-order":
						value.Sequence = 1
					case "callback-chain":
						value.PreviousSHA256 = changed
					case "callback-native":
						value.Native.Start++
					case "callback-helper":
						value.Helper.Executable.SHA256 = changed
					}
				})
			case "result-exit", "result-incomplete", "result-native", "result-last-ack", "result-output":
				var value nativeRepairDebtResult
				fixture.mutate(t, "native-result.json", &value, func() {
					switch state {
					case "result-exit":
						value.ExitCode = 1
					case "result-incomplete":
						value.Completed = false
					case "result-native":
						value.Native.Start++
					case "result-last-ack":
						value.LastAckSHA256 = changed
					case "result-output":
						value.OutputSHA256 = changed
					}
				})
			case "configuration", "host-protection", "reasons-holds", "packages", "scripts", "payload-metadata", "core-restart", "core-image", "core-inode", "core-mtime", "core-hardlink":
				var value nativeRepairDebtObservation
				fixture.mutate(t, "observed.json", &value, func() {
					switch state {
					case "configuration":
						value.AdministratorSHA256 = changed
					case "host-protection":
						value.HostSHA256 = changed
					case "reasons-holds":
						value.ReasonsSHA256 = changed
					case "packages":
						value.PackagesSHA256 = changed
					case "scripts":
						value.NativeScriptsSHA256 = changed
					case "payload-metadata":
						value.PayloadMetadataSHA256 = changed
					case "core-restart":
						value.Core.Start++
					case "core-image":
						value.Core.Executable.SHA256 = changed
					case "core-inode":
						value.Core.Executable.Identity.Inode++
					case "core-mtime":
						value.Core.Executable.Identity.ModifiedSec++
					case "core-hardlink":
						value.Core.Executable.Identity.Links = 2
					}
				})
			case "registration-state", "registration-error", "registration-selection", "registration-version":
				var value nativeRepairDebtRegistration
				fixture.mutate(t, "registration.json", &value, func() {
					switch state {
					case "registration-state":
						value.State = "half-configured"
					case "registration-error":
						value.Flag = "reinstreq"
					case "registration-selection":
						value.Selection = "deinstall"
					case "registration-version":
						value.Version = "5.00.2"
					}
				})
			case "manager-generation":
				var value nativeRepairDebtStarted
				fixture.mutate(t, "native-started.json", &value, func() { value.Native.Executable.Identity.Inode++ })
			case "dispatcher-content", "socket-type":
				var value nativeRepairDebtArmed
				fixture.mutate(t, "armed.json", &value, func() {
					if state == "dispatcher-content" {
						value.Dispatcher.Content = []byte("#!/bin/sh\nexit 0\n")
					} else {
						value.Socket.Mode = syscall.S_IFREG | 0600
					}
				})
			case "resources":
				var value nativeRepairDebtResources
				fixture.mutate(t, "resources-closed.json", &value, func() { value.DispatcherAbsent = false })
			case "helper-bytes":
				if err := os.WriteFile(filepath.Join(fixture.path, "repair-helper"), []byte("foreign helper bytes\n"), 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "extra-marker":
				fixture.raw(t, "recovery-approval.json", []byte("{\"completed\":true}\n"))
			case "surviving-socket":
				fixture.raw(t, "native-handoff.sock", []byte("still present\n"))
			case "missing-record":
				if err := fixture.root.Remove("native-hook-pre-remove.json"); err != nil {
					t.Fatal(err)
				}
			case "noncanonical":
				fixture.raw(t, "registration.json", append([]byte(" "), fixture.records["registration.json"]...))
			}
			// Rebind all changed hashes. The semantic consumer, not a stale hash,
			// must refuse the forged positive-looking terminal record.
			fixture.seal(t)
			if state == "closed-operation" || state == "closed-record-count" {
				var value nativeRepairDebtClosure
				fixture.mutate(t, "terminal-closed.json", &value, func() {
					if state == "closed-operation" {
						value.Operation = "upgrade"
					} else {
						value.Records["foreign.json"] = changed
					}
				})
			}
			ctx := t.Context()
			if state == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if state == "nil-context" {
				ctx = nil
			}
			err := fixture.inspect(t, ctx)
			if (err == nil) != (state == "inactive" || state == "active") {
				t.Fatal("incorrect candidate terminal admission", state, err)
			}
			if state == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled inspection continued", err)
			}
		})
	}
}

func TestNativeRepairDebtRejectsFlatTerminalWithoutRootBindings(t *testing.T) {
	fixture := newNativeRepairDebtFixture(t, true)
	if err := fixture.inspect(t, t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := verifyNativeRepairDebtAt(t.Context(), fixture.path, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())); err == nil {
		t.Fatal("unbound flat terminal records acquired production root admission")
	}
}

func TestNativeRepairDebtCandidateConsumerRejectsChangedDirectoryOwnership(t *testing.T) {
	for _, state := range []string{"shared-record", "symlink-record", "unsafe-record", "helper-mode", "helper-link", "directory-mode", "directory-replacement"} {
		t.Run(state, func(t *testing.T) {
			fixture := newNativeRepairDebtFixture(t, false)
			name := filepath.Join(fixture.path, "registration.json")
			switch state {
			case "shared-record":
				if err := os.Link(name, name+"-shared"); err != nil {
					t.Fatal(err)
				}
			case "symlink-record":
				if err := os.Rename(name, name+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(name+"-original", name); err != nil {
					t.Fatal(err)
				}
			case "unsafe-record":
				if err := os.Chmod(name, 0644); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "directory-mode":
				if err := os.Chmod(fixture.path, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "directory-replacement":
				if err := os.Rename(fixture.path, fixture.path+"-retained"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.RemoveAll(fixture.path + "-retained"); err != nil {
						t.Error(err)
					}
				})
				if err := os.Mkdir(fixture.path, 0700); err != nil {
					t.Fatal(err)
				}
			case "helper-mode":
				if err := os.Chmod(filepath.Join(fixture.path, "repair-helper"), 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "helper-link":
				if err := os.Link(filepath.Join(fixture.path, "repair-helper"), filepath.Join(fixture.path, "shared-helper")); err != nil {
					t.Fatal(err)
				}
			}
			if err := fixture.inspect(t, t.Context()); err == nil {
				t.Fatal("unsafe terminal custody accepted", state)
			}
		})
	}
}

func TestNativeRepairDebtPostInvokePhaseEvidence(t *testing.T) {
	for _, active := range []bool{false, true} {
		fixture := newNativeRepairDebtProfileFixture(t, active, "", "", true)
		if err := fixture.inspect(t, t.Context()); err != nil {
			t.Fatal(err)
		}
		fixture.raw(t, "native-hook-post-remove.json", []byte("foreign receipt"))
		if err := fixture.inspect(t, t.Context()); err == nil {
			t.Fatal("three-script repair accepted an extra post-remove receipt")
		}
		if err := fixture.root.Remove("native-hook-post-remove.json"); err != nil {
			t.Fatal(err)
		}
		var ack nativeRepairDebtAcknowledgment
		fixture.mutate(t, "native-hook-post-install.json", &ack, func() { ack.Sequence = 4 })
		fixture.seal(t)
		if err := fixture.inspect(t, t.Context()); err == nil {
			t.Fatal("three-script repair accepted a skipped acknowledgment")
		}
	}
	for _, state := range []string{"missing-policy", "other-cli", "other-policy", "extra-script", "other-member", "missing-member"} {
		t.Run(state, func(t *testing.T) {
			plan := newNativeRepairDebtProfileFixture(t, false, "", "", true).plan
			archive := &plan.Source.Origin.Artifact.Archive
			switch state {
			case "missing-policy":
				plan.Source.DEBRemovalPolicy = ""
			case "other-cli":
				plan.Source.DEBRemovalPolicy = strings.Replace(plan.Source.DEBRemovalPolicy, plan.Source.Tool.Executable.SHA256, strings.Repeat("e", 64), 1)
			case "other-policy":
				plan.Source.DEBRemovalPolicy += "# other policy"
			case "extra-script":
				archive.Scripts = append(archive.Scripts, nativeRepairDebtScript{Name: "postrm", Size: 1, SHA256: plan.Source.Tool.Executable.SHA256})
			case "other-member":
				archive.Members[0].SHA256 = strings.Repeat("e", 64)
			case "missing-member":
				archive.Members = archive.Members[1:]
			}
			if err := validateNativeRepairDebtExecution(plan); err == nil {
				t.Fatal("repair accepted a changed removal profile")
			}
		})
	}
}

func TestNativeRepairDebtGenerationReceipt(t *testing.T) {
	for _, state := range []string{"original", "missing", "different-archive", "changed-exit", "retroactive-v1"} {
		t.Run(state, func(t *testing.T) {
			v2 := state != "retroactive-v1"
			f := newNativeRepairReceiptFixture(t, false, "", "", true, v2)
			var ack nativeRepairDebtAcknowledgment
			var res nativeRepairDebtResult
			f.mutate(t, "native-hook-post-install.json", &ack, func() {
				switch state {
				case "missing":
					ack.Receipt = nil
				case "different-archive":
					ack.Receipt.ArchiveSHA256 = strings.Repeat("e", 64)
				case "retroactive-v1":
					ack.Receipt = &DEBRepairGenerationReceipt{strings.Repeat("e", 64), strings.Repeat("f", 64), strings.Repeat("a", 64)}
				}
			})
			f.mutate(t, "native-result.json", &res, func() {
				res.LastAckSHA256 = nativeDebtDigest(f.records["native-hook-post-install.json"])
				res.Receipt = ack.Receipt
				if state == "changed-exit" {
					res.Receipt.InventorySHA256 = strings.Repeat("a", 64)
				}
			})
			f.seal(t)
			if err := f.inspect(t, t.Context()); (err == nil) != (state == "original") {
				t.Fatalf("state %s: %v", state, err)
			}
		})
	}
}
