//go:build linux

package system

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeUpdateAdmissionFixture() *nativeUpdatePreparation {
	p := nativeUpdatePairFixture()
	p.Candidate.Archive.Members = append(p.Candidate.Archive.Members, nativeUpdateMember{Path: nativeRemovalAdmissionPath, Kind: "file", Mode: 0644, Size: int64(len(nativeRemovalAdmissionConfiguration)), SHA256: apkTransitionDigest([]byte(nativeRemovalAdmissionConfiguration))})
	return p
}

func TestNativeUpdateAdmissionPayloadIsExactAndDEBOnly(t *testing.T) {
	for _, format := range []string{packageFormatDEB, packageFormatRPM, "apk"} {
		inventory := newNativeUpdateInventory()
		inventory.format = format
		inventory.result.identity.name = "syswarden-base"
		sink, err := inventory.tarMember(format, nativeRemovalAdmissionPath, &tar.Header{Name: nativeRemovalAdmissionPath, Mode: 0644, Size: int64(len(nativeRemovalAdmissionConfiguration)), Typeflag: tar.TypeReg})
		if (err == nil) != (format == packageFormatDEB) {
			t.Fatal(format, err)
		}
		if err == nil {
			if _, err := sink.Write([]byte(nativeRemovalAdmissionConfiguration)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, change := range []string{"exact", "bytes", "mode", "type", "size", "target"} {
		p := nativeUpdateAdmissionFixture()
		member := &p.Candidate.Archive.Members[len(p.Candidate.Archive.Members)-1]
		switch change {
		case "bytes":
			member.SHA256 = p.Source.Archive.Members[0].SHA256
		case "mode":
			member.Mode = 0666
		case "type":
			member.Kind = "symlink"
		case "size":
			member.Size++
		case "target":
			member.Target = "/other"
		}
		_, _, err := nativeUpdateAdmissionMember(p.Candidate.Archive)
		if (err == nil) != (change == "exact") {
			t.Fatal(change, err)
		}
	}
}

func TestNativeUpdateDEBPolicyFollowsAuthenticatedCLIGeneration(t *testing.T) {
	plan := nativeUpdatePairFixture()
	policyFor := func(archive *nativeUpdateArchive) string {
		t.Helper()
		cli, ok := nativeUpdateArchiveMember(*archive, qualificationPackageCLIPath)
		if !ok {
			t.Fatal("missing fixture CLI")
		}
		policy, err := nativeDEBRemovalFinishPolicy(cli.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		archive.debPostInvoke = true
		archive.Members = append(archive.Members, nativeUpdateMember{
			Path: nativeRemovalAdmissionPath, Kind: "file", Mode: 0644,
			Size: int64(len(policy)), SHA256: apkTransitionDigest([]byte(policy)),
		})
		return policy
	}
	source := policyFor(&plan.Source.Archive)
	target := policyFor(&plan.Candidate.Archive)
	if source == target {
		t.Fatal("fixture did not change CLI generation")
	}
	for _, tc := range []struct {
		phase, policy string
		ok            bool
	}{
		{"pre-remove", source, true}, {"pre-install", source, true}, {"post-install", target, true},
		{"pre-install", target, false}, {"post-install", source, false},
		{"pre-install", source + "# administrator option\n", false},
		{"post-install", target + "# administrator option\n", false},
	} {
		archive := plan.Source.Archive
		if nativeUpdateAfterPhase(packageFormatDEB, tc.phase) {
			archive = plan.Candidate.Archive
		}
		if err := attestNativeDPKGArchivePolicy(archive, []byte(tc.policy)); (err == nil) != tc.ok {
			t.Fatalf("%s expected acceptance %t, got %v", tc.phase, tc.ok, err)
		}
	}
}

func TestNativeUpdateAdmissionAdditionCannotAdoptAdministratorPolicy(t *testing.T) {
	p := nativeUpdateAdmissionFixture()
	if err := validateNativeUpdatePair(p); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"etc", "etc/dpkg", "etc/dpkg/dpkg.cfg.d"} {
		if !nativeUpdateAdmissionAddition(p, nativeUpdateMember{Path: name, Kind: "directory", Mode: 0755}) {
			t.Fatal(name)
		}
	}
	for _, member := range []nativeUpdateMember{{Path: "etc/dpkg/dpkg.cfg", Kind: "file", Mode: 0644}, {Path: "etc/dpkg/other", Kind: "directory", Mode: 0755}, {Path: "etc", Kind: "directory", Mode: 0777}} {
		if nativeUpdateAdmissionAddition(p, member) {
			t.Fatal("foreign policy admitted", member)
		}
	}
	p.Candidate.Archive.Members = p.Candidate.Archive.Members[:len(p.Candidate.Archive.Members)-1]
	if nativeUpdateAdmissionAddition(p, nativeUpdateMember{Path: "etc", Kind: "directory", Mode: 0755}) {
		t.Fatal("missing signed policy admitted shared path")
	}
}

func TestNativeUpdateAdmissionWatchesKeepAdministratorNeighborsStrict(t *testing.T) {
	for _, kind := range []string{"new-policy", "new-policy-unrelated-write", "source-replacement", "source-write-restore", "source-neighbor-write", "recovery-write", "preexisting-foreign-policy"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "etc/dpkg/dpkg.cfg.d")
			if err := os.MkdirAll(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			guard := filepath.Join(root, nativeRemovalAdmissionPath)
			neighbor := filepath.Join(parent, "administrator")
			if err := os.WriteFile(neighbor, []byte("log /var/log/dpkg.log\n"), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			p := nativeUpdateAdmissionFixture()
			upgrading := kind != "recovery-write"
			source := kind == "source-replacement" || kind == "source-write-restore" || kind == "source-neighbor-write" || kind == "recovery-write"
			if source || kind == "preexisting-foreign-policy" {
				if err := os.WriteFile(guard, []byte(nativeRemovalAdmissionConfiguration), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			if source {
				p.Source.Archive.Members = append(p.Source.Archive.Members, p.Candidate.Archive.Members[len(p.Candidate.Archive.Members)-1])
			}
			fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			monitor := &nativeUpdateMonitor{fd: fd, filters: map[int]map[string]bool{}}
			defer monitor.Close()
			err = monitor.watchRemovalAdmissionAt(t.Context(), p, upgrading, root)
			if kind == "preexisting-foreign-policy" {
				if err == nil {
					t.Fatal("existing administrator policy adopted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "new-policy":
				if err := os.WriteFile(guard+".dpkg-new", []byte(nativeRemovalAdmissionConfiguration), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				if err := os.Rename(guard+".dpkg-new", guard); err != nil {
					t.Fatal(err)
				}
			case "source-replacement":
				if err := os.WriteFile(guard+".dpkg-new", []byte(nativeRemovalAdmissionConfiguration), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				if err := os.Rename(guard+".dpkg-new", guard); err != nil {
					t.Fatal(err)
				}
			case "source-write-restore", "recovery-write":
				for _, data := range []string{"changed\n", nativeRemovalAdmissionConfiguration} {
					if err := os.WriteFile(guard, []byte(data), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
				}
			case "new-policy-unrelated-write", "source-neighbor-write":
				if err := os.WriteFile(neighbor, []byte("changed\n"), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			err = monitor.Revalidate(t.Context())
			allowed := kind == "new-policy" || kind == "source-replacement"
			if (err == nil) != allowed {
				t.Fatal("wrong mutation custody", kind, err)
			}
			if !allowed && monitor.Revalidate(t.Context()) == nil {
				t.Fatal("mutation evidence was cleared")
			}
		})
	}
}
