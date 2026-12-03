//go:build linux

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func nativePayloadParentFixture(t *testing.T) (*nativeUpdatePreparation, map[string]nativeOpenRCProof, map[string]nativeOpenRCProof) {
	t.Helper()
	root := t.TempDir()
	plan := nativeUpdateAdmissionFixture()
	plan.Candidate.Archive.Members = append(plan.Candidate.Archive.Members, nativeUpdateMember{Path: nativeCronWriterPath, Kind: "file", Mode: 0600, Size: int64(len(nativeCronWriterContent)), SHA256: apkTransitionDigest([]byte(nativeCronWriterContent))})
	before, after := map[string]nativeOpenRCProof{}, map[string]nativeOpenRCProof{}
	for _, name := range []string{"opt", "opt/syswarden", "opt/syswarden/bin", "usr", "usr/lib", "usr/lib/systemd", "usr/lib/systemd/system", "usr/lib/systemd/system/syswarden-core.service.d", "etc", "etc/dpkg", "etc/dpkg/dpkg.cfg.d", "usr/lib/syswarden"} {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(full, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
		info, err := os.Stat(full)
		if err != nil {
			t.Fatal(err)
		}
		after[name+"/"] = nativeOpenRCProof{identity: info}
		if !strings.HasPrefix(name, "etc") && name != "usr/lib/syswarden" {
			before[name+"/"] = after[name+"/"]
		}
	}
	return plan, before, after
}
func TestNativeUpdatePayloadMetadataPreservesOriginalAncestryAcrossApprovedAdditions(t *testing.T) {
	plan, before, after := nativePayloadParentFixture(t)
	original, err := nativeUpdatePayloadParentProofs(plan, false, before)
	if err != nil {
		t.Fatal(err)
	}
	next, err := nativeUpdatePayloadParentProofs(plan, true, after)
	if err != nil {
		t.Fatal(err)
	}
	a, err := activationOpenRCProofDigest(original)
	if err != nil {
		t.Fatal(err)
	}
	b, err := activationOpenRCProofDigest(next)
	if err != nil || a != b {
		t.Fatal("approved added ancestry changed original metadata", err)
	}
	// Replacing any original directory still changes the retained proof.
	replacement := t.TempDir()
	info, err := os.Stat(replacement)
	if err != nil {
		t.Fatal(err)
	}
	after["opt/syswarden/"] = nativeOpenRCProof{identity: info}
	next, err = nativeUpdatePayloadParentProofs(plan, true, after)
	if err != nil {
		t.Fatal(err)
	}
	b, err = activationOpenRCProofDigest(next)
	if err != nil || a == b {
		t.Fatal("original inode substitution escaped metadata witness", err)
	}
}
func TestNativeUpdatePayloadMetadataRejectsMissingAndUnreviewedParents(t *testing.T) {
	for _, change := range []string{"early-addition", "missing-original", "foreign-parent", "missing-identity", "no-contract"} {
		t.Run(change, func(t *testing.T) {
			plan, _, proofs := nativePayloadParentFixture(t)
			after := true
			switch change {
			case "early-addition":
				after = false
			case "missing-original":
				delete(proofs, "opt/syswarden/")
			case "foreign-parent":
				proofs["foreign/"] = proofs["usr/"]
			case "missing-identity":
				proofs["usr/lib/syswarden/"] = nativeOpenRCProof{}
			case "no-contract":
				plan.Candidate.Archive.Members = plan.Source.Archive.Members
			}
			if _, err := nativeUpdatePayloadParentProofs(plan, after, proofs); err == nil {
				t.Fatal("unreviewed parent state accepted")
			}
		})
	}
}
func TestNativeUpdateAddedDestinationsRefuseOperatorFilesAndLateRaces(t *testing.T) {
	for _, change := range []string{"absent", "file", "symlink", "hardlink", "fifo", "shared-mode", "shared-symlink", "private-directory", "foreign-child", "late-file", "cancelled"} {
		t.Run(change, func(t *testing.T) {
			host := t.TempDir()
			if err := os.MkdirAll(filepath.Join(host, "etc/dpkg/dpkg.cfg.d"), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(host, "usr/lib"), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			root, err := os.OpenRoot(host)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: host, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}, root: root, proofs: map[string]nativeOpenRCProof{}} // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			plan := nativeUpdateAdmissionFixture()
			plan.Candidate.Archive.Members = append(plan.Candidate.Archive.Members, nativeUpdateMember{Path: "usr/lib/syswarden", Kind: "directory", Mode: 0755}, nativeUpdateMember{Path: nativeCronWriterPath, Kind: "file", Mode: 0600, Size: int64(len(nativeCronWriterContent)), SHA256: apkTransitionDigest([]byte(nativeCronWriterContent))})
			target := filepath.Join(host, nativeRemovalAdmissionPath)
			switch change {
			case "file":
				err = os.WriteFile(target, []byte(nativeRemovalAdmissionConfiguration), 0644) // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			case "symlink":
				err = os.Symlink("administrator", target)
			case "hardlink":
				original := filepath.Join(host, "administrator")
				err = os.WriteFile(original, []byte(nativeRemovalAdmissionConfiguration), 0644) // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				if err == nil {
					err = os.Link(original, target)
				}
			case "fifo":
				err = syscall.Mkfifo(target, 0600)
			case "shared-mode":
				err = os.Chmod(filepath.Dir(target), 0777) // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			case "shared-symlink":
				err = os.Rename(filepath.Dir(target), filepath.Join(host, "administrator"))
				if err == nil {
					err = os.Symlink(filepath.Join(host, "administrator"), filepath.Dir(target))
				}
			case "private-directory", "foreign-child":
				err = os.Mkdir(filepath.Join(host, "usr/lib/syswarden"), 0755) // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				if err == nil && change == "foreign-child" {
					err = os.WriteFile(filepath.Join(host, "usr/lib/syswarden/administrator"), []byte("keep"), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			if change == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err = verifyNativeUpdateAddedDestinations(ctx, plan, reader)
			if (err == nil) != (change == "absent" || change == "late-file") {
				t.Fatal("wrong destination admission", err)
			}
			if change == "late-file" {
				if err := os.WriteFile(target, []byte("administrator"), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				if verifyNativeUpdateAddedDestinations(ctx, plan, reader) == nil {
					t.Fatal("late administrator substitution admitted")
				}
				raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil || string(raw) != "administrator" {
					t.Fatal("refusal changed administrator bytes", err)
				}
			}
		})
	}
}

func TestNativeUpdateAddedDirectoryRefusesForeignMembership(t *testing.T) {
	for _, change := range []string{"exact", "foreign-file", "foreign-directory", "foreign-symlink", "missing-child"} {
		t.Run(change, func(t *testing.T) {
			host := t.TempDir()
			directory := filepath.Join(host, "usr/lib/syswarden")
			if err := os.MkdirAll(directory, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "cron-writer.lock"), []byte(nativeCronWriterContent), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch change {
			case "foreign-file":
				err = os.WriteFile(filepath.Join(directory, "administrator"), []byte("keep"), 0600)
			case "foreign-directory":
				err = os.Mkdir(filepath.Join(directory, "administrator"), 0700)
			case "foreign-symlink":
				err = os.Symlink("cron-writer.lock", filepath.Join(directory, "administrator"))
			case "missing-child":
				err = os.Remove(filepath.Join(directory, "cron-writer.lock"))
			}
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(host)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: host, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}, root: root, proofs: map[string]nativeOpenRCProof{}} // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			plan := nativeUpdateAdmissionFixture()
			plan.Candidate.Archive.Members = append(plan.Candidate.Archive.Members, nativeUpdateMember{Path: "usr/lib/syswarden", Kind: "directory", Mode: 0755}, nativeUpdateMember{Path: nativeCronWriterPath, Kind: "file", Mode: 0600, Size: int64(len(nativeCronWriterContent)), SHA256: apkTransitionDigest([]byte(nativeCronWriterContent))})
			before, err := os.ReadDir(directory)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyNativeUpdateAddedDirectoryMembership(t.Context(), plan, reader)
			if (err == nil) != (change == "exact") {
				t.Fatal("unexpected directory admission", err)
			}
			after, err := os.ReadDir(directory)
			if err != nil || len(before) != len(after) {
				t.Fatal("verification changed private directory", err)
			}
			for i := range before {
				if before[i].Name() != after[i].Name() {
					t.Fatal("verification changed a retained entry")
				}
			}
		})
	}
}
