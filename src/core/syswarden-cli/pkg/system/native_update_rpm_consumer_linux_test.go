//go:build linux

package system

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Synthetic structural input for consumer refusal controls. These tests do not
// claim native authentication; that claim has separate exact native evidence.
func nativeRPMConsumerFixture(t *testing.T) (*nativeUpdatePreparation, *nativeRPMExecutionContract) {
	t.Helper()
	preparation := strings.Repeat("a", 64)
	plan := &nativeUpdatePreparation{Format: packageFormatRPM, PackageName: "syswarden-base", retainedPath: filepath.Join(nativeUpdateRoot, "preparation-"+preparation)}
	state := &nativeRPMStateObservation{Schema: nativeRPMQueryProtocol, Source: map[string]nativeRPMQueryImage{}, SourceParents: map[string]nativeRPMQueryIdentity{nativeUpdateRoot: {Device: 1, Inode: 100, Mode: 0700}, plan.retainedPath: {Device: 1, Inode: 101, Mode: 0700}}, Runtime: []nativeRPMQueryImage{{Path: "/usr/lib64/librpm.so.10", SHA256: strings.Repeat("e", 64)}}, RuntimeParents: map[string]nativeRPMQueryIdentity{"/usr/lib64": {Device: 1, Inode: 10, Mode: 0755}}, RuntimeSHA256: strings.Repeat("f", 64)}
	guard, loaderState := nativeRPMLoaderReviewedFixture(t)
	state.Runtime, state.RuntimeParents = loaderState.Runtime, loaderState.RuntimeParents
	for i, version := range []string{"v5.00.0", "v5.00.1"} {
		record := nativeUpdateArtifactRecord{Version: version, ManifestSHA256: apkTransitionDigest([]byte("manifest" + version)), SignatureSHA256: apkTransitionDigest([]byte("signature" + version))}
		record.Artifact.PackageName = plan.PackageName
		record.Artifact.Size = 4
		record.Artifact.SHA256 = apkTransitionDigest([]byte(version))
		record.Artifact.Filename = plan.PackageName + "-" + strings.TrimPrefix(version, "v") + "-1.x86_64.rpm"
		record.Archive.Members = []nativeUpdateMember{{Path: "opt/syswarden/bin/syswarden-cli", Kind: "file", Mode: 0750, Size: 4, SHA256: strings.Repeat("1", 64)}}
		h := nativeRPMQueryHeader{Tags: map[string]nativeRPMQueryTag{}}
		for name, kind := range nativeRPMQueryTagKinds() {
			h.Tags[name] = nativeRPMQueryTag{Kind: kind}
		}
		set := func(tag, value string) {
			v := h.Tags[tag]
			v.Present = true
			v.Strings = [][]byte{[]byte(value)}
			h.Tags[tag] = v
		}
		for name, value := range map[string]string{"NAME": plan.PackageName, "VERSION": strings.TrimPrefix(version, "v"), "RELEASE": "1", "ARCH": "x86_64", "DIRNAMES": "/opt/syswarden/bin/", "BASENAMES": "syswarden-cli"} {
			set(name, value)
		}
		v := h.Tags["DIRINDEXES"]
		v.Present = true
		v.Numbers = []uint64{0}
		h.Tags["DIRINDEXES"] = v
		for _, pair := range [][2]string{{"preinst", "PREIN"}, {"postinst", "POSTIN"}, {"prerm", "PREUN"}, {"postrm", "POSTUN"}} {
			script := "#!/bin/sh\nexit 0\n"
			set(pair[1], script)
			set(pair[1]+"PROG", "/bin/sh")
			record.Archive.Scripts = append(record.Archive.Scripts, nativeUpdateScript{pair[0], int64(len(script)), apkTransitionDigest([]byte(script))})
		}
		role := []string{"source", "candidate"}[i]
		path := filepath.Join(plan.retainedPath, role, record.Artifact.Filename)
		input := nativeRPMQueryPackageInput{role, path, version, record.Artifact, record.ManifestSHA256, record.SignatureSHA256}
		state.Packages = append(state.Packages, nativeRPMQueryPackage{input, h, nativeRPMQueryPackageVerification{Method: "rpmVerifySignatures", RequiredLevel: 3, ConsumedBytes: 4}})
		for name, hash := range map[string]string{path: record.Artifact.SHA256, filepath.Join(filepath.Dir(path), updateManifestAssetName): record.ManifestSHA256, filepath.Join(filepath.Dir(path), updateManifestSignatureAssetName): record.SignatureSHA256} {
			state.Source[name] = nativeRPMQueryImage{Path: name, Identity: nativeRPMQueryIdentity{Size: 4}, SHA256: hash}
		}
		if i == 0 {
			plan.Source = record
		} else {
			plan.Candidate = record
		}
	}
	state.Headers = []nativeRPMQueryHeader{cloneNativeRPMState(state).Packages[0].Header}
	v := state.Headers[0].Tags["FILESTATES"]
	v.Present = true
	v.Numbers = []uint64{0}
	state.Headers[0].Tags["FILESTATES"] = v
	state.Reasons = plan.PackageName + "\t0\t5.00.0\t1\tx86_64\tuser\n"
	nativeRPMConsumerSeal(t, state)
	var err error
	plan.RPMHeaders, err = nativeRPMPreparedHeaders(state, plan)
	if err != nil {
		t.Fatal(err)
	}
	contract := &nativeRPMExecutionContract{Guard: guard, Schema: "syswarden-rpm-execution-contract/v3", PreparationSHA256: preparation, Review: state, CoordinatorMembers: map[string]apkTransitionIdentity{"preparation-" + preparation: {Device: 1, Inode: 101}}, Installer: "/usr/bin/rpm", Arguments: []string{"--upgrade", state.Packages[1].Input.Path}, NativeGuardRequired: true}
	if err := validateNativeRPMExecutionContract(contract, plan, preparation); err != nil {
		t.Fatal(err)
	}
	return plan, contract
}
func nativeRPMConsumerSeal(t *testing.T, state *nativeRPMStateObservation) {
	t.Helper()
	state.ProofSHA256 = ""
	var err error
	state.ProofSHA256, err = nativeRPMStateDigest(state)
	if err != nil {
		t.Fatal(err)
	}
}

func TestNativeRPMConsumerRefusesResealedRoleAndManifestSubstitution(t *testing.T) {
	for _, name := range []string{"role-swap", "manifest-substitution", "policy-disable", "package-path"} {
		t.Run(name, func(t *testing.T) {
			plan, c := nativeRPMConsumerFixture(t)
			s := c.Review
			switch name {
			case "role-swap":
				s.Packages[0], s.Packages[1] = s.Packages[1], s.Packages[0]
			case "manifest-substitution":
				p := &s.Packages[0]
				p.Input.ManifestSHA256 = strings.Repeat("9", 64)
				name := filepath.Join(filepath.Dir(p.Input.Path), updateManifestAssetName)
				v := s.Source[name]
				v.SHA256 = p.Input.ManifestSHA256
				s.Source[name] = v
			case "policy-disable":
				s.Packages[0].Verification.VSFlags = 1
			case "package-path":
				p := &s.Packages[0]
				old := p.Input.Path
				p.Input.Path = filepath.Join(filepath.Dir(old), "replacement.rpm")
				v := s.Source[old]
				delete(s.Source, old)
				v.Path = p.Input.Path
				s.Source[p.Input.Path] = v
			}
			nativeRPMConsumerSeal(t, s)
			if err := validateNativeRPMExecutionContract(c, plan, c.PreparationSHA256); err == nil {
				t.Fatal("resealed changed package authority admitted")
			}
		})
	}
}
func TestNativeRPMConsumerInstalledHeaderAndOwnerRefusals(t *testing.T) {
	for _, name := range []string{"script-bytes", "file-state", "duplicate-owner"} {
		t.Run(name, func(t *testing.T) {
			plan, c := nativeRPMConsumerFixture(t)
			s := c.Review
			switch name {
			case "script-bytes":
				v := s.Headers[0].Tags["PREIN"]
				v.Strings = [][]byte{[]byte("changed\n")}
				s.Headers[0].Tags["PREIN"] = v
			case "file-state":
				v := s.Headers[0].Tags["FILESTATES"]
				v.Numbers = []uint64{1}
				s.Headers[0].Tags["FILESTATES"] = v
			case "duplicate-owner":
				h := cloneNativeRPMState(s).Headers[0]
				v := h.Tags["NAME"]
				v.Strings = [][]byte{[]byte("z-owner")}
				h.Tags["NAME"] = v
				s.Headers = append(s.Headers, h)
				s.Reasons += "z-owner\t0\t5.00.0\t1\tx86_64\tuser\n"
			}
			nativeRPMConsumerSeal(t, s)
			plan.rpmState = s
			if err := attestNativeRPMFileOwner(nativeObservationInputsForUpdate(plan), false, "/opt/syswarden/bin/syswarden-cli"); err == nil {
				t.Fatal("changed installed ownership admitted")
			}
		})
	}
}
func TestNativeRPMConsumerUsesActualHeadersWithoutCommandFallback(t *testing.T) {
	plan, c := nativeRPMConsumerFixture(t)
	plan.rpmState = c.Review
	inputs := nativeObservationInputsForUpdate(plan)
	invoked := false
	read := func(context.Context, string, ...string) ([]byte, error) {
		invoked = true
		return nil, fmt.Errorf("unexpected native command")
	}
	if _, _, err := observeNativeUpdateDatabaseWithReaderInputs(t.Context(), inputs, false, read); err != nil {
		t.Fatal(err)
	}
	if invoked {
		t.Fatal("RPM observation reached formatted CLI fallback")
	}
	if err := attestNativeRPMFileOwner(inputs, false, "/opt/syswarden/bin/syswarden-cli"); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeRPMInstalledScript(inputs, false, "preinst"); err != nil {
		t.Fatal(err)
	}
	inputs.rpmState = nil
	if _, _, err := observeNativeUpdateDatabaseWithReaderInputs(t.Context(), inputs, false, read); err == nil || invoked {
		t.Fatal("missing full proof reached native fallback")
	}
}
func TestNativeRPMConsumerSerializedProofCannotDispatch(t *testing.T) {
	_, contract := nativeRPMConsumerFixture(t)
	if err := compareNativeRPMExecutionProof(t.Context(), contract, nil, nil); err == nil {
		t.Fatal("serialized proof substituted for live custody")
	}
	h := &nativeUpdateHandoff{plan: &nativeUpdatePreparation{Format: packageFormatRPM}}
	if err := h.run(t.Context(), "unused"); err == nil {
		t.Fatal("unadmitted RPM guard reached native dispatch")
	}
}
func TestNativeRPMOwnedJournalDetectsUnknownAndRestoredEntry(t *testing.T) {
	for _, name := range []string{"unknown", "restored"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			journal := &nativeRPMOwnedDelta{watch: fd, created: map[string]bool{}}
			defer journal.Close()
			journal.rootWD, err = unix.InotifyAddWatch(fd, root, unix.IN_CREATE|unix.IN_DELETE|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO)
			if err != nil {
				t.Fatal(err)
			}
			if name == "unknown" {
				if err := os.WriteFile(filepath.Join(root, "unowned"), []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				p := filepath.Join(root, "owned")
				if err := os.WriteFile(p, []byte("same"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := journal.events(map[string]bool{"root/owned": true}); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("same"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := journal.events(map[string]bool{"root/owned": true}); err == nil {
				t.Fatal("unowned or restored entry accepted")
			}
		})
	}
}

// Lossless installed-header fixtures retain every fixed protocol field. They
// replace the old formatted CLI rows without weakening native proof validation.
func nativeRPMConsumerInstalledFixture(t *testing.T, after bool) *nativeUpdatePreparation {
	plan, contract := nativeRPMConsumerFixture(t)
	state := contract.Review
	index := 0
	if after {
		index = 1
	}
	state.Headers = []nativeRPMQueryHeader{cloneNativeRPMState(state).Packages[index].Header}
	v := state.Headers[0].Tags["FILESTATES"]
	v.Present = true
	v.Numbers = []uint64{0}
	state.Headers[0].Tags["FILESTATES"] = v
	version := strings.TrimPrefix([]string{plan.Source.Version, plan.Candidate.Version}[index], "v")
	state.Reasons = plan.PackageName + "\t0\t" + version + "\t1\tx86_64\tuser\n"
	nativeRPMConsumerSeal(t, state)
	plan.rpmState = state
	return plan
}
func nativeRPMConsumerTriggerFixture(t *testing.T, plan *nativeUpdatePreparation, prefix, path string) {
	t.Helper()
	header := nativeRPMQueryHeader{Tags: map[string]nativeRPMQueryTag{}}
	for name, kind := range nativeRPMQueryTagKinds() {
		header.Tags[name] = nativeRPMQueryTag{Kind: kind}
	}
	stringsTag := func(name, value string) {
		v := header.Tags[name]
		v.Present = true
		v.Strings = [][]byte{[]byte(value)}
		header.Tags[name] = v
	}
	numbersTag := func(name string, value uint64) {
		v := header.Tags[name]
		v.Present = true
		v.Numbers = []uint64{value}
		header.Tags[name] = v
	}
	for name, value := range map[string]string{"NAME": "vendor", "VERSION": "1", "RELEASE": "1", "ARCH": "x86_64", prefix + "NAME": path, prefix + "VERSION": "", prefix + "SCRIPTS": "#!/bin/sh\nexit 0\n", prefix + "SCRIPTPROG": "/bin/sh"} {
		stringsTag(name, value)
	}
	numbersTag(prefix+"FLAGS", 65536)
	numbersTag(prefix+"INDEX", 0)
	numbersTag(prefix+"SCRIPTFLAGS", 0)
	if prefix != "TRIGGER" {
		numbersTag(prefix+"PRIORITIES", 1000000)
	}
	plan.rpmState.Headers = append(plan.rpmState.Headers, header)
	plan.rpmState.Reasons += "vendor\t0\t1\t1\tx86_64\tuser\n"
	nativeRPMConsumerSeal(t, plan.rpmState)
}
func TestNativeRPMObservationSnapshotCopiesLosslessHeaders(t *testing.T) {
	plan := nativeRPMConsumerInstalledFixture(t, false)
	view := nativeObservationInputsForUpdate(plan)
	original := cloneNativeRPMState(view.rpmState)
	value := plan.rpmState.Headers[0].Tags["PREIN"]
	value.Strings[0][0] = 'X'
	plan.rpmState.Headers[0].Tags["PREIN"] = value
	plan.rpmState.Packages[0].Input.Role = "candidate"
	delete(plan.rpmState.Source, plan.rpmState.Packages[0].Input.Path)
	if !reflect.DeepEqual(original, view.rpmState) {
		t.Fatal("observation snapshot shares mutable RPM proof inputs")
	}
	if _, _, err := observeNativeUpdateDatabaseWithReaderInputs(t.Context(), view, false, func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("snapshot used CLI fallback")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Add one retired build-ID path to both the authenticated structural source
// header and independent source payload. The candidate deliberately omits it.
func nativeRPMConsumerRetiredSourceFixture(t *testing.T, plan *nativeUpdatePreparation) {
	t.Helper()
	path := "usr/lib/.build-id/ab/" + strings.Repeat("c", 38)
	plan.Source.Archive.Members = append(plan.Source.Archive.Members, nativeUpdateMember{Path: path, Kind: "symlink", Mode: 0777, Target: "../../../../opt/syswarden/bin/syswarden-cli"})
	h := &plan.rpmState.Packages[0].Header
	dirs := h.Tags["DIRNAMES"]
	dirs.Strings = append(dirs.Strings, []byte("/usr/lib/.build-id/ab/"))
	h.Tags["DIRNAMES"] = dirs
	bases := h.Tags["BASENAMES"]
	bases.Strings = append(bases.Strings, []byte(strings.Repeat("c", 38)))
	h.Tags["BASENAMES"] = bases
	indexes := h.Tags["DIRINDEXES"]
	indexes.Numbers = append(indexes.Numbers, 1)
	h.Tags["DIRINDEXES"] = indexes
	plan.rpmState.Headers[0] = cloneNativeRPMState(plan.rpmState).Packages[0].Header
	states := plan.rpmState.Headers[0].Tags["FILESTATES"]
	states.Present = true
	states.Numbers = []uint64{0, 0}
	plan.rpmState.Headers[0].Tags["FILESTATES"] = states
	nativeRPMConsumerSeal(t, plan.rpmState)
	var err error
	plan.RPMHeaders, err = nativeRPMPreparedHeaders(plan.rpmState, plan)
	if err != nil {
		t.Fatal(err)
	}
	candidatePaths, err := nativeRPMHeaderPaths(plan.rpmState.Packages[1].Header)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range candidatePaths {
		if candidate == "/"+path {
			t.Fatal("retired fixture path remains in candidate")
		}
	}
}

func TestNativeRPMExecutionRefusesHistoricalOrMissingGuardAuthority(t *testing.T) {
	for _, change := range []string{"execution-v1", "execution-v2", "missing-guard", "guard-v1", "missing-loader"} {
		t.Run(change, func(t *testing.T) {
			plan, contract := nativeRPMConsumerFixture(t)
			switch change {
			case "execution-v1":
				contract.Schema = "syswarden-rpm-execution-contract/v1"
			case "execution-v2":
				contract.Schema = "syswarden-rpm-execution-contract/v2"
			case "missing-guard":
				contract.Guard = nil
			case "guard-v1":
				contract.Guard.Schema = "syswarden-rpm-native-guard-contract/v1"
			case "missing-loader":
				contract.Guard.Loader = nil
			}
			if err := validateNativeRPMExecutionContract(contract, plan, contract.PreparationSHA256); err == nil {
				t.Fatal("historical or incomplete guard contract supplied execution authority", change)
			}
		})
	}
}
