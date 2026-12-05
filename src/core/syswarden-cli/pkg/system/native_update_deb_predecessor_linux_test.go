//go:build linux

package system

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeHistoricalDEBPredecessorFixture() *nativeUpdatePreparation {
	p := nativeUpdatePairFixture()
	p.PackageName = "syswarden"
	p.Source.Version = "v4.10.4"
	p.SourceContract = "historical-4.10.4-deb-noop-upgrade-v1"
	p.Source.Artifact.SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
	p.Source.Archive.Scripts = nativeUpdateHistoricalDEBScriptsFixture()
	return p
}

func TestNativeUpdateDebPredecessorMembership(t *testing.T) {
	p := nativeHistoricalDEBPredecessorFixture()
	p.Candidate.Archive.Members = append(p.Candidate.Archive.Members, nativeUpdateMember{Path: "etc/dpkg/dpkg.cfg.d/99-example", Kind: "file"})
	cli := p.Source.Archive.Members[0]
	p.historical = &nativeHistoricalExecutable{
		original: nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Mode: unix.S_IFREG | 0750}, SHA256: cli.SHA256},
		fenced:   nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Mode: unix.S_IFREG | 0640}, SHA256: cli.SHA256},
	}
	members, err := nativeHistoricalDEBMembers(p)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]nativeUpdateMember{}
	for _, m := range members {
		if _, present := got[m.Path]; present {
			t.Fatalf("duplicate predecessor member %q", m.Path)
		}
		got[m.Path] = m
	}
	for _, dir := range []string{".", "var", "var/lib", "var/lib/dpkg", "var/lib/dpkg/info", "etc", "etc/dpkg", "etc/dpkg/dpkg.cfg.d", "usr/lib/systemd/system"} {
		if !nativeHistoricalDEBShared(got[dir]) {
			t.Fatalf("missing original shared directory %q", dir)
		}
	}
	for _, script := range p.Source.Archive.Scripts {
		m := got["var/lib/dpkg/info/syswarden."+script.Name]
		if m.Kind != "file" || m.SHA256 != script.SHA256 || m.Size != script.Size || m.Mode != 0755 || nativeHistoricalDEBShared(m) {
			t.Fatalf("historical maintainer script differs: %+v", m)
		}
	}
	if _, found := got["etc/dpkg/dpkg.cfg.d/99-example"]; found || got[cli.Path].Mode != cli.Mode&^0111 || p.Source.Archive.Members[0] != cli {
		t.Fatal("predecessor inventory changed its signed source or included candidate-only payload")
	}
	p.historical.fenced.Identity.Mode = p.historical.original.Identity.Mode
	if _, err := nativeHistoricalDEBMembers(p); err == nil {
		t.Fatal("accepted an unaccounted historical executable mode")
	}
	p.historical = nil
	p.Source.Archive.Scripts = p.Source.Archive.Scripts[:3]
	if _, err := nativeHistoricalDEBMembers(p); err == nil {
		t.Fatal("accepted a three-script view of the four-script original")
	}
	p.Source.Archive.Scripts = nativeUpdateHistoricalDEBScriptsFixture()
	p.Source.Artifact.SHA256 = strings.Repeat("d", 64)
	if _, err := nativeHistoricalDEBMembers(p); err == nil {
		t.Fatal("accepted another source with the same four scripts")
	}
}

func TestNativeUpdateDebPredecessorSealedPlan(t *testing.T) {
	const content = "inert archive operand"
	p := nativeHistoricalDEBPredecessorFixture()
	p.Candidate.Artifact = updateArtifact{SHA256: apkTransitionDigest([]byte(content)), Size: int64(len(content))}
	original, err := os.CreateTemp(t.TempDir(), "archive")
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if _, err := original.WriteString(content); err != nil {
		t.Fatal(err)
	}
	first, err := sealNativeDEBArchive(t.Context(), original, p.Candidate.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := sealNativeDEBArchive(t.Context(), original, p.Candidate.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	execution := nativeUpdateExecution{SourceArtifactSHA256: p.Source.Artifact.SHA256, CandidateArtifactSHA256: p.Candidate.Artifact.SHA256}
	for _, test := range []string{"new descriptor with identical bytes", "different approved source", "different approved candidate", "unsealed operand"} {
		t.Run(test, func(t *testing.T) {
			h := nativeUpdateHandoff{plan: p, execution: execution}
			h.debArchiveOperand = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), first.Fd())
			operand := first
			switch test {
			case "new descriptor with identical bytes":
				operand = second
			case "different approved source":
				h.execution.SourceArtifactSHA256 = strings.Repeat("a", 64)
			case "different approved candidate":
				h.execution.CandidateArtifactSHA256 = strings.Repeat("a", 64)
			case "unsealed operand":
				operand = original
				h.debArchiveOperand = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), original.Fd())
			}
			_, err := h.holdHistoricalDEBPredecessor(t.Context(), operand)
			if err == nil || !strings.Contains(err.Error(), "approved source and sealed candidate operand") && !strings.Contains(err.Error(), "archive is not immutable") {
				t.Fatalf("unexpected authority decision: %v", err)
			}
		})
	}
}

func TestNativeUpdateDebPredecessorGeneration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("historical package inventory requires root-owned fixtures")
	}
	root := t.TempDir()
	const content = "identical installed bytes"
	file := nativeUpdateMember{Path: "prerm", Kind: "file", Mode: 0755, Size: int64(len(content)), SHA256: apkTransitionDigest([]byte(content))}
	name := filepath.Join(root, file.Path)
	makeFile := func() {
		t.Helper()
		if err := os.WriteFile(name, []byte(content), 0755); err != nil { // #nosec G306 -- reproduces the signed mode of an inert maintainer script.
			t.Fatal(err)
		}
		if err := os.Chmod(name, 0755); err != nil { // #nosec G302 -- this fixture requires the signed script mode regardless of the caller's umask.
			t.Fatal(err)
		}
	}
	dir := filepath.Join(root, "etc")
	makeDir := func() {
		t.Helper()
		if err := os.Mkdir(dir, 0755); err != nil { // #nosec G301 -- reproduces a shared package directory in a private fixture.
			t.Fatal(err)
		}
	}
	makeFile()
	makeDir()
	p := nativeHistoricalDEBPredecessor{members: []nativeUpdateMember{file, {Path: "etc", Kind: "parent"}, {Path: ".", Kind: "parent"}}}
	var err error
	// A temporary directory can have a nondefault label (or an unmapped
	// policy utility) in a user namespace. The native observer must refuse
	// that fixture; exercise the full positive path on a qualifying root.
	label := make([]byte, 4096)
	if n, err := unix.Lgetxattr(name, "security.selinux", label); err == nil {
		if err := attestNativeDefaultSELinuxLabel(t.Context(), name, label[:n]); err != nil {
			t.Skipf("temporary fixture cannot attest its default SELinux label: %v", err)
		}
	}
	p.original, err = p.observe(t.Context(), root, false)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("filesystem does not expose generation handles: %v", err)
	}
	if err != nil || len(p.original) != len(p.members) {
		t.Fatalf("incomplete original generations: %v", err)
	}
	if err := p.revalidate(t.Context(), root, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated"), []byte("administrator"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.revalidate(t.Context(), root, true); err != nil {
		t.Fatalf("ordinary child creation changed shared directory generation: %v", err)
	}
	if err := os.Rename(name, name+".original"); err != nil {
		t.Fatal(err)
	}
	makeFile()
	if err := p.revalidate(t.Context(), root, false); err == nil {
		t.Fatal("preinst accepted a replaced script with identical signed bytes")
	}
	if err := p.revalidate(t.Context(), root, true); err != nil {
		t.Fatalf("postinst required superseded predecessor scripts: %v", err)
	}
	if err := unix.Setxattr(dir, "user.local", []byte("preserve"), 0); err != nil {
		t.Fatal(err)
	}
	if err := p.revalidate(t.Context(), root, true); err == nil {
		t.Fatal("postinst accepted changed administrator attributes")
	}
	if err := unix.Removexattr(dir, "user.local"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".original"); err != nil {
		t.Fatal(err)
	}
	makeDir()
	if err := p.revalidate(t.Context(), root, true); err == nil {
		t.Fatal("postinst accepted a replacement shared directory")
	}
	if _, err := os.Stat(filepath.Join(dir+".original", "unrelated")); err != nil {
		t.Fatal(err)
	}
}

func TestNativeUpdateDebPredecessorComparesFilesystemGenerations(t *testing.T) {
	root := t.TempDir()
	observed := func(path string) debInstallObject {
		t.Helper()
		file, err := os.Open(path) // #nosec G304 -- the fixture selects its own private objects.
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		generation, err := debFinishFileGeneration(file)
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("filesystem does not expose generation handles: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		return debInstallObject{Generation: generation}
	}
	const content = "identical installed bytes"
	files := map[string]debInstallObject{}
	for _, name := range []string{"original", "replacement"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		files[name] = observed(path)
	}
	dir := observed(root)
	p := nativeHistoricalDEBPredecessor{members: []nativeUpdateMember{{Path: "prerm", Kind: "file"}, {Path: ".", Kind: "parent"}}, original: map[string]debInstallObject{"prerm": files["original"], ".": dir}}
	if err := p.compare(p.original, false); err != nil {
		t.Fatal(err)
	}
	if err := p.compare(map[string]debInstallObject{".": dir}, true); err != nil {
		t.Fatal(err)
	}
	for _, test := range []string{"identical bytes in a replacement", "missing script", "extra directory", "changed shared attributes", "missing root", "unobserved original"} {
		t.Run(test, func(t *testing.T) {
			source := p
			source.original = maps.Clone(p.original)
			current := maps.Clone(p.original)
			switch test {
			case "identical bytes in a replacement":
				current["prerm"] = files["replacement"]
			case "missing script":
				delete(current, "prerm")
			case "extra directory":
				current["unrelated"] = dir
			case "changed shared attributes":
				changed := dir
				changed.AttributesSHA256 = apkTransitionDigest([]byte("different"))
				current["."] = changed
			case "missing root":
				delete(current, ".")
			case "unobserved original":
				delete(source.original, "prerm")
			}
			if err := source.compare(current, false); err == nil {
				t.Fatal("accepted a divergent original or current generation inventory")
			}
		})
	}
}
