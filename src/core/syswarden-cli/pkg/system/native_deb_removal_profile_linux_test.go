//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func nativeRemovalProfileTestArchive(t *testing.T, name, policy string, scripts map[string][]byte) *os.File {
	t.Helper()
	data := append(nativeActivationTestPayload(t),
		qualificationTarFixtureEntry{name: "opt/syswarden/bin/syswarden-tui", mode: 0750, payload: []byte("fixture TUI")},
		qualificationTarFixtureEntry{name: "opt/syswarden/signatures.json", mode: 0640, payload: []byte("{}")},
		qualificationTarFixtureEntry{name: nativeCronWriterPath, mode: 0600, payload: []byte(nativeCronWriterContent)},
		qualificationTarFixtureEntry{name: nativeRemovalAdmissionPath, mode: 0644, payload: []byte(policy)},
		qualificationTarFixtureEntry{name: "usr/local/bin/syswarden", mode: 0777, typeflag: tar.TypeSymlink, linkname: "/" + qualificationPackageCLIPath},
		qualificationTarFixtureEntry{name: "usr/local/bin/syswarden-tui", mode: 0777, typeflag: tar.TypeSymlink, linkname: "/opt/syswarden/bin/syswarden-tui"},
	)
	control := []qualificationTarFixtureEntry{{name: "control", mode: 0644, payload: nativeHeaderTestDEBControl(name)}}
	for _, phase := range []string{"preinst", "postinst", "prerm", "postrm"} {
		if body, present := scripts[phase]; present {
			control = append(control, qualificationTarFixtureEntry{name: phase, mode: 0755, payload: body})
		}
	}
	var archive bytes.Buffer
	archive.WriteString("!<arch>\n")
	appendQualificationARMember(t, &archive, "debian-binary", []byte("2.0\n"))
	appendQualificationARMember(t, &archive, "control.tar.gz", qualificationTarGzipFixture(t, control))
	appendQualificationARMember(t, &archive, "data.tar.gz", qualificationTarGzipFixture(t, data))
	return openQualificationPayloadFixture(t, "profile.deb", archive.Bytes())
}

func TestNativeDEBRemovalProfilesRequireExactPolicyAndCallbackSet(t *testing.T) {
	cli := nativeActivationTestPayload(t)[0].payload
	rendered := t.TempDir()
	if err := os.WriteFile(filepath.Join(rendered, "cli"), cli, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-B", "src/core/syswarden-cli/pkg/system/testdata/render_deb_removal_profile.py")
	cmd.Dir = "../../../../.."
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "DEB_PROFILE_TEST_DIR=" + rendered}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("render DEB lifecycle controls: %v: %s", err, output)
	}
	root, err := os.OpenRoot(rendered)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	policy, err := nativeDEBRemovalFinishPolicy(apkTransitionDigest(cli))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range nativeProductPackageNames {
		scripts := make(map[string][]byte)
		for _, phase := range []string{"preinst", "postinst", "prerm"} {
			for _, builder := range []string{"local", "workflow"} {
				raw, err := root.ReadFile(filepath.Join(builder, name, phase+".sh"))
				if err != nil {
					t.Fatal(err)
				}
				if original := scripts[phase]; original != nil && !bytes.Equal(original, raw) {
					t.Fatalf("local and workflow %s scripts differ for %s", phase, name)
				}
				scripts[phase] = raw
			}
		}
		var historical, postInvoke nativeUpdateArchive
		for _, test := range []struct {
			name, policy string
			four, v1, v2 bool
		}{
			{"historical", nativeRemovalAdmissionConfiguration, true, true, false},
			{"post-invoke", policy, false, false, true},
			{"missing-postrm", nativeRemovalAdmissionConfiguration, false, false, false},
			{"extra-postrm", policy, true, false, false},
			{"other-signed-cli", strings.Replace(policy, apkTransitionDigest(cli), strings.Repeat("1", 64), 1), false, false, false},
			{"additional-action", policy + "post-invoke=false\n", false, false, false},
		} {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				controls := maps.Clone(scripts)
				if test.four {
					controls["postrm"] = []byte("#!/bin/sh\nexit 0\n")
				}
				if test.v1 {
					for phase := range controls {
						controls[phase] = []byte("#!/bin/sh\nexit 0\n")
					}
				}
				file := nativeRemovalProfileTestArchive(t, name, test.policy, controls)
				update, updateErr := readNativeUpdateArchive(t.Context(), packageTarget{format: packageFormatDEB}, file)
				_, newErr := readNativeRemovalFinishDEB(t.Context(), file)
				if test.v1 {
					historical = update
				}
				if test.v2 {
					postInvoke = update
				}
				if (updateErr == nil) != (test.v1 || test.v2) || update.debPostInvoke != test.v2 || (newErr == nil) != test.v2 {
					t.Fatalf("update reader: %v, post-invoke reader: %v", updateErr, newErr)
				}
			})
		}
		for _, pair := range []struct {
			source, target nativeUpdateArchive
			contract       string
		}{
			{historical, postInvoke, nativeUpdateProtocol},
			{postInvoke, postInvoke, nativeUpdateDEBPostInvokeSource},
		} {
			plan := nativeUpdatePairFixture()
			plan.PackageName = name
			plan.Source.Archive = pair.source
			plan.Candidate.Archive = pair.target
			if err := validateNativeUpdatePair(plan); err != nil || plan.SourceContract != pair.contract {
				t.Fatalf("source and target control profiles: %s, %v", plan.SourceContract, err)
			}
			if err := attestNativeDPKGArchivePolicy(pair.target, []byte(policy)); err != nil {
				t.Fatal("failed to attest signed target policy", err)
			}
			if err := attestNativeDPKGArchivePolicy(pair.target, []byte(nativeRemovalAdmissionConfiguration)); err == nil {
				t.Fatal("accepted legacy host policy for the post-invoke target")
			}
			if err := attestNativeDPKGArchivePolicy(pair.target, nil); err == nil {
				t.Fatal("accepted missing host policy")
			}
		}
		t.Run(name+"/previous-preinst-order", func(t *testing.T) {
			controls := maps.Clone(scripts)
			guard := `case "${1:-}" in install|upgrade) syswarden_preflight_native_removal_admission before || exit 1 ;; esac`
			dispatch := `syswarden_dispatch_native_payload_upgrade pre-install "$@" || exit 1`
			current := []byte(dispatch + "\n" + guard)
			if bytes.Count(controls["preinst"], current) != 1 {
				t.Fatal("generated preinst lacks the current policy and dispatch order")
			}
			controls["preinst"] = bytes.Replace(controls["preinst"], current, []byte(guard+"\n"+dispatch), 1)
			file := nativeRemovalProfileTestArchive(t, name, policy, controls)
			if _, err := readNativeUpdateArchive(t.Context(), packageTarget{format: packageFormatDEB}, file); err != nil {
				t.Fatal("rejected the original signed-source script profile", err)
			}
			controls["preinst"] = bytes.Replace(controls["preinst"], []byte(guard), []byte(":"), 1)
			file = nativeRemovalProfileTestArchive(t, name, policy, controls)
			if _, err := readNativeUpdateArchive(t.Context(), packageTarget{format: packageFormatDEB}, file); err == nil {
				t.Fatal("accepted an altered previous preinst")
			}
		})
		t.Run(name+"/changed-upgrade-dispatch", func(t *testing.T) {
			controls := maps.Clone(scripts)
			call := []byte(`syswarden_dispatch_native_payload_upgrade pre-install "$@" || exit 1`)
			if bytes.Count(controls["preinst"], call) != 1 {
				t.Fatal("fixture lacks its original upgrade dispatch")
			}
			controls["preinst"] = bytes.Replace(controls["preinst"], call, []byte(":"), 1)
			file := nativeRemovalProfileTestArchive(t, name, policy, controls)
			if _, err := readNativeUpdateArchive(t.Context(), packageTarget{format: packageFormatDEB}, file); err == nil {
				t.Fatal("accepted a post-invoke archive with changed upgrade dispatch")
			}
		})
		testNativeDEBRemovalScriptMutations(t, name, policy, apkTransitionDigest(cli), scripts)
	}
}

func testNativeDEBRemovalScriptMutations(t *testing.T, name, policy, digest string, scripts map[string][]byte) {
	t.Helper()
	for _, change := range []struct{ name, phase, before, after string }{
		{"missing-preinst", "preinst", "    syswarden_deb_origin_hook preinst || exit 1\n", ""},
		{"wrong-postinst-phase", "postinst", "    syswarden_deb_origin_hook postinst || exit 1", "    syswarden_deb_origin_hook preinst || exit 1"},
		{"optional-callback", "postinst", "syswarden_deb_origin_hook postinst || exit 1", "syswarden_deb_origin_hook postinst || true"},
		{"unreachable-callback", "postinst", "        /opt/syswarden/bin/syswarden-cli install\n    fi\n    syswarden_deb_origin_hook postinst", "        exit 0\n        /opt/syswarden/bin/syswarden-cli install\n    fi\n    syswarden_deb_origin_hook postinst"},
		{"duplicate-callback", "preinst", "    syswarden_deb_origin_hook preinst || exit 1", "    syswarden_deb_origin_hook preinst || exit 1\n    syswarden_deb_origin_hook preinst || exit 1"},
		{"foreign-origin-image", "postinst", digest, strings.Repeat("2", 64)},
		{"weakened-peer-check", "preinst", "== SOCK_SEQPACKET;", "== SOCK_STREAM;"},
		{"missing-seal", "prerm", "internal-native-removal-seal", "status"},
		{"wrong-seal-package", "prerm", "[ \"${DPKG_MAINTSCRIPT_PACKAGE:-}\" = \"" + name + "\" ] || exit 1\n[ \"${DPKG_MAINTSCRIPT_NAME:-}\" = prerm ]", "[ \"${DPKG_MAINTSCRIPT_PACKAGE:-}\" = \"other\" ] || exit 1\n[ \"${DPKG_MAINTSCRIPT_NAME:-}\" = prerm ]"},
		{"missing-frame", "prerm", ": <<'" + debTerminalTag + "'", ":"},
		{"frame-ignores-status", "prerm", "\nexit $?\n: <<'", "\nexit 0\n: <<'"},
		{"extra-frame", "prerm", "\n" + debTerminalTag + "\n", "\n" + debTerminalTag + "\n" + debTerminalTag + "\n"},
		{"changed-program", "prerm", "\nsyswarden_deb_terminal_verify\n" + debTerminalTag, "\nexit 0\n" + debTerminalTag},
	} {
		t.Run(name+"/"+change.name, func(t *testing.T) {
			controls := maps.Clone(scripts)
			before := []byte(change.before)
			if bytes.Count(controls[change.phase], before) != 1 {
				t.Fatal("test mutation does not match exactly one generated boundary")
			}
			controls[change.phase] = bytes.Replace(controls[change.phase], before, []byte(change.after), 1)
			file := nativeRemovalProfileTestArchive(t, name, policy, controls)
			if _, err := readNativeRemovalFinishDEB(t.Context(), file); err == nil {
				t.Fatalf("accepted altered %s", change.phase)
			}
		})
	}
}
