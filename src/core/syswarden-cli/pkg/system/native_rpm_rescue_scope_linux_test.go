//go:build linux

package system

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func rpmRescueTestScope(t *testing.T) rpmRescuePreparation {
	t.Helper()
	p := nativeRPMConsumerInstalledFixture(t, false)
	native, err := rpmRescueNativeState(t.Context(), p, p.rpmState)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []*rpmRescueArtifact{&native.Source, &native.Candidate} {
		role.Artifact.OS = "linux"
		role.Artifact.Architecture = "amd64"
		role.Artifact.Format = packageFormatRPM
	}
	digest := strings.Repeat("a", 64)
	return rpmRescuePreparation{
		Schema: "syswarden-rpm-rescue-preparation/v2", Mode: "inactive",
		Machine: rpmRescueMachine{digest, digest, digest}, Native: native,
		BootSequence:      []string{"ordinary", "stopped-target-rescue", "cold-return"},
		NativeStateSHA256: p.rpmState.ProofSHA256, HostSHA256: digest, AdministratorSHA256: digest, DiskAdministratorSHA256: digest, RuntimeActivationPending: true,
	}
}

func TestFullRPMRescueRequiresItsOwnControlledProfile(t *testing.T) {
	original := rpmRescueTestScope(t)
	controlled := original
	controlled.ControllerSHA256 = strings.Repeat("b", 64)
	controlled.ColdProtectionSHA256 = strings.Repeat("c", 64)
	controlled.BackupParent = &rpmRescueBackupReview{Action: rpmRescueCreateParent, ParentSHA256: strings.Repeat("d", 64), DefaultLabel: "system_u:object_r:var_t:s0"}
	for _, tc := range []struct {
		source, candidate, schema string
		controller, admitted      bool
	}{
		{baseNativePackageName, baseNativePackageName, "v2", false, true},
		{baseNativePackageName, baseNativePackageName, "v4", true, true},
		{compatibilityNativePackageName, compatibilityNativePackageName, "v5", true, true},
		{compatibilityNativePackageName, compatibilityNativePackageName, "v4", true, false},
		{compatibilityNativePackageName, compatibilityNativePackageName, "v2", false, false},
		{compatibilityNativePackageName, compatibilityNativePackageName, "v5", false, false},
		{baseNativePackageName, baseNativePackageName, "v5", true, false},
		{compatibilityNativePackageName, baseNativePackageName, "v5", true, false},
	} {
		record := original
		if tc.controller {
			record = controlled
		}
		record.Schema = "syswarden-rpm-rescue-preparation/" + tc.schema
		for i, artifact := range []*rpmRescueArtifact{&record.Native.Source, &record.Native.Candidate} {
			name := []string{tc.source, tc.candidate}[i]
			target, err := nativeUpdateTarget(artifact.Version, packageFormatRPM, name)
			if err != nil {
				t.Fatal(err)
			}
			artifact.Artifact.PackageName, artifact.Artifact.Filename = name, target.filename
		}
		wire, err := apkExecutionJSON(record)
		if err != nil {
			t.Fatal(err)
		}
		_, err = decodeRPMRescuePreparation(wire, apkTransitionDigest(wire))
		if (err == nil) != tc.admitted {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestRPMRescueExactRepairRequiresDedicatedOrigin(t *testing.T) {
	r := rpmRescueTestScope(t)
	r.Native.Source = r.Native.Candidate
	r.Schema = "syswarden-rpm-rescue-preparation/v6"
	r.ControllerSHA256, r.ColdProtectionSHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	r.BackupParent = &rpmRescueBackupReview{Action: rpmRescueCreateParent, ParentSHA256: strings.Repeat("c", 64), DefaultLabel: "system_u:object_r:var_t:s0"}
	r.Repair = &rpmRescueRepairAuthority{OriginExecution: strings.Repeat("d", 64), OriginClosure: strings.Repeat("e", 64), OriginPreparation: strings.Repeat("f", 64), Original: r.Native.Source, Coordinator: r.Native.Candidate, CoordinatorCLI: r.Native.CandidateCLISHA256}
	r.Native.RepairAuthoritySHA256, _ = nativeRPMStateDigest(r.Repair)
	verify := func(record rpmRescuePreparation) error {
		wire, err := apkExecutionJSON(record)
		if err != nil {
			return err
		}
		_, err = decodeRPMRescuePreparation(wire, apkTransitionDigest(wire))
		return err
	}
	if err := verify(r); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*rpmRescuePreparation){
		func(x *rpmRescuePreparation) { x.Schema = "syswarden-rpm-rescue-preparation/v4" },
		func(x *rpmRescuePreparation) { x.Native.Candidate.Artifact.SHA256 = strings.Repeat("1", 64) },
		func(x *rpmRescuePreparation) { x.Native.RepairAuthoritySHA256 = strings.Repeat("2", 64) },
		func(x *rpmRescuePreparation) { x.ControllerSHA256 = "" },
		func(x *rpmRescuePreparation) { x.Repair = nil },
	} {
		altered := r
		change(&altered)
		if verify(altered) == nil {
			t.Fatal("unbound repair was accepted")
		}
	}
}

func TestRPMRescueScopeRequiresCompleteApprovedReview(t *testing.T) {
	r := rpmRescueTestScope(t)
	raw, err := apkExecutionJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	sha := apkTransitionDigest(raw)
	if _, err := decodeRPMRescuePreparation(raw, sha); err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*rpmRescuePreparation){
		"stale schema":                 func(s *rpmRescuePreparation) { s.Schema += "x" },
		"missing return boot":          func(s *rpmRescuePreparation) { s.BootSequence = s.BootSequence[:2] },
		"online dispatch":              func(s *rpmRescuePreparation) { s.ExecutionAuthorized = true },
		"missing ordinary observation": func(s *rpmRescuePreparation) { s.HostSHA256 = "" },
		"wrong package name": func(s *rpmRescuePreparation) {
			s.Native.Candidate.Artifact.PackageName = compatibilityNativePackageName
		},
		"wrong architecture": func(s *rpmRescuePreparation) { s.Native.Source.Artifact.Architecture = "i686" },
		"wrong order": func(s *rpmRescuePreparation) {
			s.Native.Candidate, s.Native.Source = s.Native.Source, s.Native.Candidate
		},
		"missing signature":  func(s *rpmRescuePreparation) { s.Native.Candidate.SignatureSHA256 = "" },
		"same artifact":      func(s *rpmRescuePreparation) { s.Native.Source.Artifact.SHA256 = s.Native.Candidate.Artifact.SHA256 },
		"missing filesystem": func(s *rpmRescuePreparation) { s.Machine.RootFilesystemSHA256 = "" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			modify(&changed)
			wire, err := apkExecutionJSON(changed)
			if err != nil {
				t.Fatal(err)
			}
			for _, approval := range []string{sha, apkTransitionDigest(wire)} {
				if _, err := decodeRPMRescuePreparation(wire, approval); err == nil {
					t.Fatal("altered rescue scope accepted")
				}
			}
		})
	}
	for _, wire := range [][]byte{
		raw[:len(raw)-1],
		append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"other","schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"other":false,"schema":`), 1),
	} {
		if _, err := decodeRPMRescuePreparation(wire, apkTransitionDigest(wire)); err == nil {
			t.Fatal("noncanonical scope accepted")
		}
	}
}

func TestRPMRescueMachineAndBootBinding(t *testing.T) {
	ordinary := rpmRescueMachine{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)}
	rescue := ordinary
	rescue.BootSHA256 = strings.Repeat("d", 64)
	if err := checkRPMRescueBootBinding(ordinary, rescue); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []rpmRescueMachine{ordinary, {rescue.RootFilesystemSHA256, rescue.RootFilesystemSHA256, rescue.BootSHA256}, {rescue.MachineSHA256, rescue.MachineSHA256, rescue.BootSHA256}} {
		if checkRPMRescueBootBinding(ordinary, changed) == nil {
			t.Fatal("wrong machine, filesystem or boot accepted")
		}
	}
	if id, err := rpmRescueID([]byte("12345678-9abc-4def-8123-456789abcdef\n"), true); err != nil || len(id) != 32 {
		t.Fatal("canonical UUID rejected", err)
	}
	for _, input := range []string{"", strings.Repeat("f", 32), strings.Repeat("0", 32), "invalid", " 123456789abc4def8123456789abcdef"} {
		if _, err := rpmRescueID([]byte(input), false); err == nil {
			t.Fatal("invalid machine identifier accepted")
		}
	}
}

func TestRPMRescueSameVersionDiagnostic(t *testing.T) {
	record := rpmRescueTestScope(t)
	record.Native.Candidate.Version = record.Native.Source.Version
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeRPMRescuePreparation(raw, apkTransitionDigest(raw))
	if err == nil || !strings.Contains(err.Error(), "same-version reinstall") || !strings.Contains(err.Error(), "rpm -V --noscripts") {
		t.Fatalf("same-version review did not explain how to verify the installed package: %v", err)
	}
	for _, versions := range [][2]string{{"", ""}, {"invalid", "invalid"}, {"v5.00.1", "v5.00.0"}} {
		err := validateNativeRPMUpgrade(versions[0], versions[1])
		if err == nil || strings.Contains(err.Error(), "same-version reinstall") {
			t.Fatalf("invalid or older candidate received reinstall guidance: %v", err)
		}
	}
}

func TestRPMRescuePendingTriggersRemainPending(t *testing.T) {
	p, _ := nativeRPMGroupedTriggerFixture(t, false, "TRANSFILETRIGGER")
	s, err := rpmRescueNativeState(t.Context(), p, p.rpmState)
	if err != nil || s.TriggerGroupsForReview != 2 || !validSHA256(s.TriggerInventorySHA256) {
		t.Fatal("unreviewed triggers lost their separate inventory", err)
	}
}

func TestRPMRescuePersistentAdministratorStateAndYumLink(t *testing.T) {
	host := nativeOpenRCObserver{root: t.TempDir(), uid: systemTestUID(t), gid: systemTestGID(t)}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := &nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	for _, d := range []string{"etc", "etc/dnf", "run", "run/systemd", "run/systemd/system"} {
		if err := root.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.WriteFile("etc/dnf/dnf.conf", []byte("[main]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("dnf/dnf.conf", "etc/yum.conf"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.file("etc/yum.conf", 1<<20); err == nil {
		t.Fatal("unreviewed alias accepted as a regular file")
	}
	if err := observeNativeRPMYumConfig(r); err != nil {
		t.Fatal(err)
	}
	if r.proofs["etc/yum.conf"].content != "dnf/dnf.conf" || r.proofs["etc/dnf/dnf.conf"].content != "[main]\n" {
		t.Fatal("alias or target was not retained")
	}
	capture := func() string {
		t.Helper()
		d, err := rpmRescueDiskAdministrator(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	original := capture()
	if err := root.WriteFile("run/systemd/system/operator.service", []byte("transient"), 0600); err != nil {
		t.Fatal(err)
	}
	if capture() != original {
		t.Fatal("rescue disk witness used runtime state")
	}
	if err := root.WriteFile("etc/dnf/dnf.conf", []byte("[main]\nplugins=0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if capture() == original {
		t.Fatal("administrator change was not detected")
	}
	if err := root.Remove("etc/yum.conf"); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("../other.conf", "etc/yum.conf"); err != nil {
		t.Fatal(err)
	}
	if err := observeNativeRPMYumConfig(r); err == nil {
		t.Fatal("unexpected YUM link target accepted")
	}
}

func TestRPMRescueAdministratorVolumeBinding(t *testing.T) {
	sample := func(dev uint64) nativeUpdateDataEntry {
		return nativeUpdateDataEntry{Path: "operator.conf", Identity: apkTransitionIdentity{Device: dev, Inode: 80}}
	}
	ordinary, rescue := []nativeUpdateDataEntry{sample(12)}, []nativeUpdateDataEntry{sample(28)}
	if err := bindRPMRescueAdministratorVolume(ordinary, 12); err != nil {
		t.Fatal(err)
	}
	if err := bindRPMRescueAdministratorVolume(rescue, 28); err != nil {
		t.Fatal(err)
	}
	if ordinary[0] != rescue[0] || ordinary[0].Identity.Inode != 80 {
		t.Fatal("approved volume changed across boots")
	}
	if err := bindRPMRescueAdministratorVolume([]nativeUpdateDataEntry{sample(12), sample(32)}, 12); err == nil {
		t.Fatal("administrator object from a second filesystem entered the single-volume approval")
	}
}

func TestRPMRescueScriptletsRequireBothSignedRepresentations(t *testing.T) {
	plan := new(nativeUpdatePreparation)
	state := nativeRPMStateObservation{Packages: make([]nativeRPMQueryPackage, 2)}
	for i, archive := range []*nativeUpdateArchive{&plan.Source.Archive, &plan.Candidate.Archive} {
		h := nativeRPMQueryHeader{Tags: map[string]nativeRPMQueryTag{}}
		for tag, name := range map[string]string{"PREIN": "preinst", "POSTIN": "postinst", "PREUN": "prerm", "POSTUN": "postrm"} {
			body := []byte("#!/bin/sh\n# " + name + "\n")
			h.Tags[tag] = nativeRPMQueryTag{Present: true, Kind: "string", Strings: [][]byte{body}}
			h.Tags[tag+"PROG"] = nativeRPMQueryTag{Present: true, Kind: "strings", Strings: [][]byte{[]byte("/bin/sh")}}
			archive.Scripts = append(archive.Scripts, nativeUpdateScript{Name: name, Size: int64(len(body)), SHA256: apkTransitionDigest(body)})
		}
		state.Packages[i].Header = h
	}
	scripts, err := rpmRescueScriptlets(plan, &state)
	if err != nil || scripts[0].Role != "candidate" || scripts[0].Phase != "pre-install" || scripts[3].Role != "source" || scripts[3].Phase != "post-remove" {
		t.Fatal("wrong four-script binding", err)
	}
	state.Packages[1].Header.Tags["POSTIN"] = state.Packages[1].Header.Tags["PREIN"]
	if _, err := rpmRescueScriptlets(plan, &state); err == nil {
		t.Fatal("altered candidate post-install accepted")
	}
}

func TestRPMRescueHyphenatedPluginCachesStayBounded(t *testing.T) {
	prefix := "/usr/lib/python3.12/site-packages/"
	for _, test := range []struct {
		name    string
		allowed bool
	}{
		{"dnf-plugins/__pycache__/debuginfo-install.cpython-312.pyc", true},
		{"dnf-plugins/__pycache__/debuginfo-install.cpython-312.opt-2.pyc", true},
		{"other/__pycache__/debuginfo-install.cpython-312.pyc", false},
		{"dnf-plugins/__pycache__/-other.cpython-312.pyc", false},
		{"dnf-plugins/__pycache__/debuginfo-install.cpython-312.opt-3.pyc", false},
	} {
		_, _, ok := nativeRPMQueryBytecodeFamily(prefix + test.name)
		if ok != test.allowed {
			t.Errorf("unexpected bytecode family result for %q", test.name)
		}
	}
}
