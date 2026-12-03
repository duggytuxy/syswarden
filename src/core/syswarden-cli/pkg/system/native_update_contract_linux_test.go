//go:build linux

package system

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeUpdatePairFixture() *nativeUpdatePreparation {
	sum := strings.Repeat("a", 64)
	members := []nativeUpdateMember{{Path: qualificationPackageCLIPath, Kind: "file", Mode: 0750, Size: 10, SHA256: sum}, {Path: nativeActivationCorePath, Kind: "file", Mode: 0750, Size: 11, SHA256: sum}, {Path: "usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf", Kind: "file", Mode: 0644, Size: 12, SHA256: sum}}
	source := nativeUpdateArchive{Members: append([]nativeUpdateMember(nil), members...), DependenciesSHA256: sum}
	source.descriptor.descriptor.NativePayloadProtocol = nativeUpdateProtocol
	candidate := source
	candidate.Members = append([]nativeUpdateMember(nil), members...)
	candidate.Members[0].SHA256 = strings.Repeat("b", 64)
	candidate.Members[1].SHA256 = strings.Repeat("c", 64)
	return &nativeUpdatePreparation{Schema: "syswarden-native-update-preparation/v1", Mode: "active", PackageName: "syswarden-base", Format: packageFormatDEB, Source: nativeUpdateArtifactRecord{Version: "v5.00.0", Archive: source}, Candidate: nativeUpdateArtifactRecord{Version: "v5.00.1", Archive: candidate}, RuntimeActivationPending: true}
}

func TestNativeUpdateReleasesOnlyExactSharedDEBDirectoryHeaders(t *testing.T) {
	for _, scenario := range []string{"normalized", "partial", "private", "empty", "not-a-directory", "wrong-mode", "wrong-digest", "lost-leaf", "rpm"} {
		t.Run(scenario, func(t *testing.T) {
			p := nativeUpdatePairFixture()
			dir := nativeUpdateMember{Path: "opt", Kind: "directory", Mode: 0755, SHA256: apkTransitionDigest(nil)}
			switch scenario {
			case "partial":
				p.Candidate.Archive.Members = append(p.Candidate.Archive.Members, nativeUpdateMember{Path: "usr", Kind: "directory", Mode: 0755, SHA256: apkTransitionDigest(nil)})
			case "private":
				dir.Path = "opt/syswarden"
			case "empty":
				dir.Path = "usr/share/doc"
			case "not-a-directory":
				dir.Kind = "symlink"
			case "wrong-mode":
				dir.Mode = 0700
			case "wrong-digest":
				dir.SHA256 = strings.Repeat("7", 64)
			case "lost-leaf":
				p.Candidate.Archive.Members = p.Candidate.Archive.Members[2:]
			case "rpm":
				p.Format = packageFormatRPM
			}
			p.Source.Archive.Members = append(p.Source.Archive.Members, dir)
			if err := validateNativeUpdatePair(p); (err == nil) != (scenario == "normalized") {
				t.Fatalf("unexpected shared directory decision: %v", err)
			}
		})
	}
}

func TestNativeUpdateHoldsSharedDEBDirectoryAndRootAcrossDispatch(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "opt")
	if err := mkdirSystemTestAt(root, "opt", 0755); err != nil {
		t.Fatal(err)
	}
	p := nativeUpdatePairFixture()
	p.Source.Archive.Members = append(p.Source.Archive.Members, nativeUpdateMember{Path: "opt", Kind: "directory", Mode: 0755, SHA256: apkTransitionDigest(nil)})
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	m := &nativeUpdateMonitor{fd: fd}
	defer m.Close()
	if err := m.holdDEBSharedParents(p, root); err != nil || len(m.directories) != 2 {
		t.Fatal("filesystem root and original shared directory were not retained", err)
	}
	if err := m.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".original"); err != nil {
		t.Fatal(err)
	}
	if err := mkdirSystemTestAt(root, "opt", 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.Revalidate(t.Context()); err == nil {
		t.Fatal("accepted a replacement of the retained shared directory")
	}
}
func TestNativeUpdatePairPreservesOwnershipDependenciesAndManagerDefinitions(t *testing.T) {
	for _, kind := range []string{"complete", "old-candidate-capability", "dependency-change", "removed-source-file", "mode-change", "unit-change", "foreign-addition", "name-conversion", "missing-pending", "mode-ambiguity", "changed-source-contract"} {
		t.Run(kind, func(t *testing.T) {
			plan := nativeUpdatePairFixture()
			switch kind {
			case "old-candidate-capability":
				plan.Candidate.Archive.descriptor.descriptor.NativePayloadProtocol = ""
			case "dependency-change":
				plan.Candidate.Archive.DependenciesSHA256 = strings.Repeat("d", 64)
			case "removed-source-file":
				plan.Candidate.Archive.Members = plan.Candidate.Archive.Members[1:]
			case "mode-change":
				plan.Candidate.Archive.Members[0].Mode = 0777
			case "unit-change":
				plan.Candidate.Archive.Members[2].SHA256 = strings.Repeat("e", 64)
			case "foreign-addition":
				plan.Candidate.Archive.Members = append(plan.Candidate.Archive.Members, nativeUpdateMember{Path: "etc/ssh/sshd_config", Kind: "file", Mode: 0600})
			case "name-conversion":
				plan.PackageName = "syswarden-unknown"
			case "missing-pending":
				plan.RuntimeActivationPending = false
			case "mode-ambiguity":
				plan.Mode = "automatic"
			case "changed-source-contract":
				plan.SourceContract = "historical-4.10.4-deb-noop-upgrade-v1"
			}
			err := validateNativeUpdatePair(plan)
			if (err == nil) != (kind == "complete") {
				t.Fatal("wrong native pair admission", err)
			}
		})
	}
}
func TestNativeUpdateNativePhaseOrderIsSourceAndFormatBound(t *testing.T) {
	for _, test := range []struct {
		format, contract string
		phases           []string
	}{{"deb", nativeUpdateDEBPostInvokeSource, []string{"pre-remove", "pre-install", "post-install"}}, {"deb", nativeUpdateProtocol, []string{"pre-remove", "pre-install", "post-remove", "post-install"}}, {"rpm", nativeUpdateProtocol, []string{"pre-install", "post-install", "pre-remove", "post-remove"}}, {"deb", "historical-4.10.4-deb-noop-upgrade-v1", []string{"pre-install", "post-install"}}, {"rpm", "historical-4.10.4-rpm-manager-refresh-v1", []string{"pre-install", "post-install"}}} {
		got, err := nativeUpdatePhases(test.format, test.contract)
		if err != nil || !reflect.DeepEqual(got, test.phases) {
			t.Fatal(got, err)
		}
	}
	for _, test := range [][2]string{{"rpm", nativeUpdateDEBPostInvokeSource}, {"apk", nativeUpdateProtocol}, {"rpm", "historical-4.10.4-deb-noop-upgrade-v1"}, {"deb", "historical-4.10.4-rpm-manager-refresh-v1"}, {"deb", "unknown"}} {
		if _, err := nativeUpdatePhases(test[0], test[1]); err == nil {
			t.Fatal("foreign phase contract admitted")
		}
	}
	if nativeUpdateAfterPhase("deb", "pre-remove") || !nativeUpdateAfterPhase("rpm", "pre-remove") || !nativeUpdateAfterPhase("deb", "post-remove") {
		t.Fatal("native payload boundary changed")
	}
}
func TestNativeUpdateExternalTriggerCannotAcquireCandidateEffects(t *testing.T) {
	archive := nativeUpdateArchive{Members: []nativeUpdateMember{{Path: "opt/syswarden/bin/syswarden-cli"}, {Path: "usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf"}}}
	for _, test := range []struct {
		path             string
		matches, invalid bool
	}{{"/opt", true, false}, {"/opt/syswarden", true, false}, {"/opt/syswarden/bin/syswarden-cli", true, false}, {"/", true, false}, {"/usr/lib/systemd", true, false}, {"/usr/lib64", false, false}, {"/opt/syswarden-other", false, false}, {"relative", false, true}, {"/opt/../opt", false, true}, {"/opt/*", false, true}} {
		got, err := nativeUpdateTriggerMatches(test.path, archive)
		if got != test.matches || (err != nil) != test.invalid {
			t.Fatal(test, got, err)
		}
	}
}
func TestNativeUpdateMonitorDetectsChangedThenRestoredBytes(t *testing.T) {
	for _, kind := range []string{"untouched", "write-restore", "same-byte-replace", "ignored-neighbor", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "protected")
			if err := os.WriteFile(file, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			wd, err := unix.InotifyAddWatch(fd, root, unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ATTRIB)
			if err != nil {
				if closeErr := unix.Close(fd); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal(err)
			}
			monitor := &nativeUpdateMonitor{fd: fd, filters: map[int]map[string]bool{wd: {"protected": true}}}
			defer monitor.Close()
			ctx := t.Context()
			switch kind {
			case "write-restore":
				for _, value := range []string{"changed", "original"} {
					if err := os.WriteFile(file, []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "same-byte-replace":
				replacement := filepath.Join(root, "next")
				if err := os.WriteFile(replacement, []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, file); err != nil {
					t.Fatal(err)
				}
			case "ignored-neighbor":
				if err := os.WriteFile(filepath.Join(root, "neighbor"), []byte("other"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err = monitor.Revalidate(ctx)
			allowed := kind == "untouched" || kind == "ignored-neighbor"
			if (err == nil) != allowed {
				t.Fatal("wrong preserved state decision", err)
			}
			if !allowed && kind != "cancelled" && monitor.Revalidate(t.Context()) == nil {
				t.Fatal("draining evidence cleared prior detected mutation")
			}
		})
	}
}
func TestNativeUpdateApprovalAndHookInputsFailBeforeMutation(t *testing.T) {
	var missingContext context.Context // Deliberate absent authority, not a background operation.
	if _, err := nativeUpdateGate("not-a-digest"); err == nil {
		t.Fatal("untrusted gate identity accepted")
	}
	raw, err := nativeUpdateGate(strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "/execution-"+strings.Repeat("a", 64)+"/candidate-helper") || strings.Contains(string(raw), "SYSWARDEN_") {
		t.Fatal("gate lost literal retained helper authority")
	}
	if err := NativeUpdateHook(missingContext, strings.Repeat("a", 64), "pre-install"); err == nil {
		t.Fatal("nil-context hook accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := nativeUpdateContext(ctx); err == nil {
		t.Fatal("cancelled native context accepted")
	}
	if _, err := PrepareNativeUpdate(missingContext, NativeUpdateRequest{}, nil); err == nil {
		t.Fatal("nil preparation admitted")
	}
	if _, err := RecoverNativeUpdate(missingContext, "", "", nil); err == nil {
		t.Fatal("nil recovery admitted")
	}
}
