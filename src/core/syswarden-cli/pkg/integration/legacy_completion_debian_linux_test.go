//go:build linux

package integration

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestDebianLocalDiversionIsAnIndependentExactDeclaration(t *testing.T) {
	const target = "/etc/operator-completion.distrib"
	row := divertedCompletion + "\n" + target + "\n:\n"
	for _, input := range []string{"", row + row, strings.Replace(row, ":\n", "other-package\n", 1), strings.Replace(row, target, divertedCompletion+".distrib", 1), row + "/etc/other\n" + target + "\nsite\n", strings.TrimSuffix(row, "\n")} {
		if localCompletionDiversion([]byte(input)) != "" {
			t.Fatal("ambiguous or absent local declaration accepted")
		}
	}
	if localCompletionDiversion([]byte("/usr/sbin/other\n/usr/sbin/other.distrib\nbase\n"+row)) != target {
		t.Fatal("unrelated diversion invalidated the selected declaration")
	}
}

func TestDebianDeclaredCompletionBindsOriginalInodeAndLocalDeclaration(t *testing.T) {
	parent, _, uid, gid := newOwnedArtifactRemovalFixture(t)
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, path := range []string{"etc/bash_completion.d", "var/lib/dpkg"} {
		if err := root.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	const file = "etc/bash_completion.d/syswarden"
	const db = "var/lib/dpkg/diversions"
	const target = "/etc/site-completion.distrib"
	content := []byte("complete -W 'red' unrelated-command\n")
	write := func(name string, raw []byte) {
		t.Helper()
		if err := root.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, content)
	read := func() LegacyBashCompletionReview {
		t.Helper()
		val, err := declaredCompletionAt(parent, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		return val
	}
	if got := read(); got.Disposition != "preserve" {
		t.Fatal("unattributed file accepted")
	}
	write(db, []byte(divertedCompletion+"\n"+target+"\n:\n"))
	initial := read()
	if initial.Disposition != "retain-operator" || initial.GenerationSHA256 == "" || initial.OwnershipSHA256 == "" {
		t.Fatal("new local declaration unbound", initial.Disposition)
	}
	extra := []byte("/usr/sbin/other\n/usr/sbin/other.distrib\nother-package\n" + divertedCompletion + "\n" + target + "\n:\n")
	write(db+".new", extra)
	if err := root.Rename(db+".new", db); err != nil {
		t.Fatal(err)
	}
	if now := read(); now != initial {
		t.Fatal("an unrelated atomic dpkg diversion update invalidated this declaration")
	}
	for _, program := range []string{"complete -W 'red' syswarden\n", "source /opt/syswarden/completion\n"} {
		write(file, []byte(program))
		if read().Disposition != "preserve" {
			t.Fatal("product-dependent or indirect Bash definition accepted")
		}
	}
	write(file, content)
	initial = read()
	write(file+".replacement", content)
	if err := root.Rename(file+".replacement", file); err != nil {
		t.Fatal(err)
	}
	if read() == initial {
		t.Fatal("new inode with identical content reused approval")
	}
	write(strings.TrimPrefix(target, "/"), content)
	if got := read(); got.Disposition != "preserve" {
		t.Fatal("retained original diversion target accepted")
	}
	if err := root.Remove(strings.TrimPrefix(target, "/")); err != nil {
		t.Fatal(err)
	}
	write(db, []byte(divertedCompletion+"\n"+target+"\nother-package\n"))
	if got := read(); got.Disposition != "preserve" {
		t.Fatal("different owner accepted")
	}
}

func TestDeclaredCompletionRejectsSymlinkedObservationRoot(t *testing.T) {
	parent := t.TempDir()
	link := filepath.Join(parent, "alias")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	if _, err := declaredCompletionAt(link, 0, 0); !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("expected refusal at the observation root, got %v", err)
	}
}
