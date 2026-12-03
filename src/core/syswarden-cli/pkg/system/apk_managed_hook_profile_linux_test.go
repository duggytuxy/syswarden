//go:build linux

package system

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func apkManagedHookFixtureMembers() []apkTransitionFixtureMember {
	members := slices.DeleteFunc(apkTransitionFixtureMembers(), func(m apkTransitionFixtureMember) bool {
		return m.header.Name == "etc" || strings.HasPrefix(m.header.Name, "etc/")
	})
	for _, dir := range []string{"usr/lib", "usr/lib/syswarden"} {
		members = append(members, apkTransitionFixtureMember{header: tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0755}})
	}
	for _, file := range []struct {
		path, content string
		mode          int64
	}{{apkRecoveryHookSourcePath, apkRecoveryHookSource, 0755}, {nativeCronWriterPath, nativeCronWriterContent, 0600}} {
		members = append(members, apkTransitionFixtureMember{header: tar.Header{Name: file.path, Typeflag: tar.TypeReg, Mode: file.mode, Size: int64(len(file.content))}, content: []byte(file.content)})
	}
	return members
}

func TestAPKManagedHookArchiveProfile(t *testing.T) {
	for _, name := range []string{"syswarden", "syswarden-base"} {
		for _, state := range []string{"exact", "directory", "public-hook", "changed-source", "missing-source", "source-mode", "no-lock", "old-version", "wrong-arch"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				members := apkManagedHookFixtureMembers()
				for i, member := range members {
					if member.header.Name == apkRecoveryHookSourcePath {
						switch state {
						case "changed-source":
							members[i].content = bytes.Clone(member.content)
							members[i].content[0] ^= 1
						case "source-mode":
							members[i].header.Mode = 0644
						case "public-hook":
							member.header.Name = apkRecoveryHookInstalledPath
							members = append(members, member)
						}
					}
				}
				switch state {
				case "directory":
					members = append(members, apkTransitionFixtureMember{header: tar.Header{Name: apkTransitionGateDirectory, Typeflag: tar.TypeDir, Mode: 0755}})
				case "missing-source", "no-lock":
					drop := apkRecoveryHookSourcePath
					if state == "no-lock" {
						drop = nativeCronWriterPath
					}
					members = slices.DeleteFunc(members, func(m apkTransitionFixtureMember) bool { return m.header.Name == drop })
				}
				controls := apkTransitionFixtureControls()
				controls[0].content = nativeHeaderTestAPKInfo(name)
				switch state {
				case "old-version":
					controls[0].content = bytes.ReplaceAll(controls[0].content, []byte("5.00.0-r0"), []byte("4.10.4-r0"))
				case "wrong-arch":
					controls[0].content = bytes.ReplaceAll(controls[0].content, []byte("arch = x86_64"), []byte("arch = noarch"))
				}
				controls[0].header.Size = int64(len(controls[0].content))
				wire := apkTransitionFixtureArchiveWithControls(t, members, controls, true)
				file := openQualificationPayloadFixture(t, "candidate.apk", wire)
				inventory, header, err := readAPKTransitionInventory(t.Context(), file)
				if state != "exact" {
					if err == nil {
						t.Fatal("unexpected archive profile accepted")
					}
					return
				}
				if err != nil || header.name != name {
					t.Fatalf("archive identity: %v, %v", header, err)
				}
				hook, err := apkTransitionRecoveryHook(inventory)
				if err != nil || hook.Path != apkRecoveryHookSourcePath || hook.SHA256 != APKRecoveryHookSHA256() {
					t.Fatalf("authenticated hook member: %v, %v", hook, err)
				}
			})
		}
	}
}

func TestAPKManagedHookTransitionRequiresOriginTransfer(t *testing.T) {
	const database = "P:syswarden\nV:5.00.0-r0\nA:x86_64\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	data := []byte(database + "\n")
	legacy := []apkTransitionMember{{Stream: "apk-data", Path: apkRecoveryHookInstalledPath}}
	if _, err := apkTransitionTriggerDirectories(data, "syswarden", legacy); err != nil {
		t.Fatal(err)
	}
	managed := []apkTransitionMember{{Stream: "apk-data", Path: apkRecoveryHookSourcePath}}
	if _, err := apkTransitionTriggerDirectories(data, "syswarden", managed); err == nil {
		t.Fatal("legacy transition admitted a new managed hook without transfer")
	}
	data = []byte(database + "F:usr/lib/syswarden\nR:apk-recovery-hook\n\n")
	if _, err := apkTransitionTriggerDirectories(data, "syswarden", legacy); err == nil {
		t.Fatal("legacy transition admitted an installed managed hook without transfer")
	}
}

func TestAPKManagedHookRegistrationPreservesIndependentDirectory(t *testing.T) {
	originalVersion := Version
	Version = "v5.00.1"
	t.Cleanup(func() { Version = originalVersion })
	host := freshAPKFixture(t, true)
	public := filepath.Join(host, apkRecoveryHookInstalledPath)
	if err := os.Remove(public); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureWrite(t, host, apkRecoveryHookSourcePath, []byte(apkRecoveryHookSource), 0755)
	anchor, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	files, err := captureAPKLauncherPayload(t.Context(), anchor)
	if err != nil || !apkPayloadUsesManagedHook(files) {
		t.Fatalf("managed payload capture: %v", err)
	}
	freshAPKFixtureCommit(t, host, true)
	raw, err := anchor.ReadFile("lib/apk/db/installed")
	if err != nil {
		t.Fatal(err)
	}
	records, err := parseAPKLauncherRegistrations(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attestAPKLauncherCommittedRegistration(records, files); err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.Lstat(apkRecoveryHookInstalledPath); !os.IsNotExist(err) {
		t.Fatalf("source attestation changed the public hook: %v", err)
	}
	reg := records["syswarden"]
	reg.entries[apkTransitionGateDirectory] = apkLauncherRegisteredEntry{mode: apkLauncherPayloadModes[apkTransitionGateDirectory]}
	if _, err := attestAPKLauncherCommittedRegistration(records, files); err == nil {
		t.Fatal("accepted an APK registration claiming the shared directory")
	}
}
