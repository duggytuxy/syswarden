//go:build linux

package system

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeUpdateDEBCandidateFixture() *nativeUpdatePreparation {
	p := nativeHistoricalDEBPredecessorFixture()
	a := nativeUpdateArchive{debPostInvoke: true}
	a.Members = []nativeUpdateMember{{Path: "opt/syswarden/tool", Kind: "file", Mode: 0644, Size: 7, SHA256: apkTransitionDigest([]byte("payload"))}}
	for _, name := range []string{"preinst", "postinst", "prerm"} {
		a.Scripts = append(a.Scripts, nativeUpdateScript{Name: name, Size: int64(len(name)), SHA256: apkTransitionDigest([]byte(name))})
	}
	p.Candidate.Archive = a
	return p
}

func TestNativeUpdateDebCandidateScope(t *testing.T) {
	for _, scenario := range []string{"three declared scripts", "four-script historical candidate", "cooperative predecessor", "unrelated archive with the same version", "inconsistent three-script inventory"} {
		t.Run(scenario, func(t *testing.T) {
			p := nativeUpdateDEBCandidateFixture()
			switch scenario {
			case "four-script historical candidate":
				p.Candidate.Archive.debPostInvoke = false
				p.Candidate.Archive.Scripts = nativeUpdateHistoricalDEBScriptsFixture()
			case "cooperative predecessor":
				p.SourceContract = nativeUpdateDEBPostInvokeSource
			case "unrelated archive with the same version":
				p.Source.Artifact.SHA256 = strings.Repeat("d", 64)
			case "inconsistent three-script inventory":
				p.Candidate.Archive.Scripts = p.Candidate.Archive.Scripts[:2]
			}
			c, err := nativeUpdateDEBCandidateFor(p)
			if scenario == "inconsistent three-script inventory" {
				if err == nil || c != nil {
					t.Fatal("accepted missing authenticated script")
				}
				return
			}
			if err != nil || (c != nil) != (scenario == "three declared scripts") {
				t.Fatalf("unexpected candidate observation scope: %v", err)
			}
		})
	}
	var absent *nativeHistoricalDEBPredecessor
	if err := absent.verifyCandidateExit(t.Context(), apkNativeProcess{}, 0); err != nil {
		t.Fatalf("changed existing cooperative exit: %v", err)
	}
	if err := (&nativeHistoricalDEBPredecessor{}).verifyCandidateExit(t.Context(), apkNativeProcess{}, 0); err != nil {
		t.Fatalf("changed historical four-script exit: %v", err)
	}
}

func TestNativeUpdateDebCandidateExitGuards(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	backend := openTestDEBFinishBackend(t, dir)
	manager := apkNativeProcess{PID: 123, Start: 456}
	c := &nativeUpdateDEBCandidateGeneration{manager: manager, postinstall: map[string]debInstallObject{"original": {}}}
	p := &nativeHistoricalDEBPredecessor{candidate: c, backend: backend}
	if err := p.verifyCandidateExit(t.Context(), manager, 124); err == nil || !strings.Contains(err.Error(), "original manager") {
		t.Fatalf("wrong child was accepted: %v", err)
	}
	otherGeneration := manager
	otherGeneration.Start++
	if err := p.verifyCandidateExit(t.Context(), otherGeneration, 123); err == nil || !strings.Contains(err.Error(), "original manager") {
		t.Fatalf("different process generation was accepted: %v", err)
	}
	lock, err := backend.parent.root.OpenFile("lock", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	fl := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(lock.Fd(), unix.F_SETLK, &fl); err != nil {
		t.Fatal(err)
	}
	err = p.verifyCandidateExit(t.Context(), manager, manager.PID)
	if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) || !strings.Contains(err.Error(), "exited successfully but its backend lock could not be reacquired") {
		t.Fatalf("lost specific backend contention: %v", err)
	}
}

func TestNativeUpdateDebCandidateGenerationAndParents(t *testing.T) {
	spec := nativeUpdateDEBCandidateFixture()
	c, err := nativeUpdateDEBCandidateFor(spec)
	if err != nil {
		t.Fatal(err)
	}
	c.postinstall = make(map[string]debInstallObject, len(c.members))
	for i, m := range c.members {
		c.postinstall[m.Path] = debInstallObject{Generation: debFinishGeneration{Inode: uint64(i + 1)}, AttributesSHA256: apkTransitionDigest(nil)}
	}
	p := &nativeHistoricalDEBPredecessor{members: []nativeUpdateMember{{Path: ".", Kind: "parent"}, {Path: "var/lib/dpkg/info", Kind: "parent"}}, original: map[string]debInstallObject{".": c.postinstall["."], "var/lib/dpkg/info": c.postinstall["var/lib/dpkg/info"]}}
	if err := p.verifyCandidateParents(c.postinstall); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyCurrent(c.postinstall); err != nil {
		t.Fatal(err)
	}
	for _, m := range c.members {
		t.Run(m.Path, func(t *testing.T) {
			changed := maps.Clone(c.postinstall)
			obj := changed[m.Path]
			obj.Generation.Generation.BirthNanoseconds++
			changed[m.Path] = obj
			if err := c.verifyCurrent(changed); err == nil {
				t.Fatal("accepted a different candidate generation with the same bytes")
			}
			if _, shared := p.original[m.Path]; shared && p.verifyCandidateParents(changed) == nil {
				t.Fatal("changed original shared directory was accepted")
			}
		})
	}
	wrong := maps.Clone(c.postinstall)
	delete(wrong, "var/lib/dpkg/info/syswarden.prerm")
	wrong["var/lib/dpkg/info/syswarden.postrm"] = debInstallObject{}
	if err := c.verifyCurrent(wrong); err == nil {
		t.Fatal("arbitrary script substituted for original prerm")
	}
}

func TestNativeUpdateDebCandidateOnDisk(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("installed candidate generation requires root-owned fixtures")
	}
	root := t.TempDir()
	p := nativeUpdateDEBCandidateFixture()
	c, err := nativeUpdateDEBCandidateFor(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"opt/syswarden", "var/lib/dpkg/info"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0755); err != nil {
			t.Fatal(err)
		} // #nosec G301 -- native directory modes inside a private fixture.
	}
	if err := os.WriteFile(filepath.Join(root, "opt/syswarden/tool"), []byte("payload"), 0644); err != nil {
		t.Fatal(err)
	} // #nosec G306 -- reproduces signed immutable data in a private fixture.
	for _, s := range c.archive.Scripts {
		name := filepath.Join(root, "var/lib/dpkg/info/syswarden."+s.Name)
		if err := os.WriteFile(name, []byte(s.Name), 0755); err != nil {
			t.Fatal(err)
		} // #nosec G306 -- signed modes for private inert files.
		if err := os.Chmod(name, 0755); err != nil {
			t.Fatal(err)
		} // #nosec G302 -- signed mode independent of the test runner's umask.
	}
	file := filepath.Join(root, "opt/syswarden/tool")
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	} // #nosec G302 -- require the file mode from the private archive fixture.
	label := make([]byte, 4096)
	if n, err := unix.Lgetxattr(file, "security.selinux", label); err == nil {
		if err := attestNativeDefaultSELinuxLabel(t.Context(), file, label[:n]); err != nil {
			t.Skipf("temporary fixture cannot attest its default SELinux label: %v", err)
		}
	}
	c.postinstall, err = c.observe(t.Context(), root)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("filesystem does not expose generation handles: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	current, err := c.observe(t.Context(), root)
	if err != nil || c.verifyCurrent(current) != nil {
		t.Fatalf("candidate was not stable: %v", err)
	}
	old := filepath.Join(root, "var/lib/dpkg/info/syswarden.postrm")
	if err := os.WriteFile(old, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.observe(t.Context(), root); err == nil {
		t.Fatal("accepted the old fourth maintainer script")
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "var/lib/dpkg/info/syswarden.prerm")
	if err := os.Rename(name, name+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("prerm"), 0755); err != nil {
		t.Fatal(err)
	} // #nosec G306 -- same signed bytes and mode in a different fixture inode.
	if err := os.Chmod(name, 0755); err != nil {
		t.Fatal(err)
	} // #nosec G302 -- enforce test fixture mode.
	current, err = c.observe(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.verifyCurrent(current); err == nil || !strings.Contains(err.Error(), "syswarden.prerm") {
		t.Fatalf("same-byte script replacement lost its diagnostic: %v", err)
	}
}

func TestNativeUpdateDebCandidateRecoveryDistinguishesSuccessfulExit(t *testing.T) {
	d, digest, execution := nativeRepairClosedFixture(t)
	var result nativeUpdateNativeResult
	if _, err := nativeUpdateRead(d, "native-result.json", &result); err != nil {
		t.Fatal(err)
	}
	result.Completed = false
	raw, err := apkExecutionJSON(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.file.Name(), "native-result.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	_, retained, evidence, err := inspectNativeUpdatePositiveRecords(t.Context(), d, digest, execution)
	if err == nil || !strings.Contains(err.Error(), "original dpkg exited 0 but the coordinator did not verify completion") || retained.Completed || retained.ExitCode != 0 || evidence != nil {
		t.Fatalf("cold recovery changed or authorized an unverified completion: %+v, %v", retained, err)
	}
}
