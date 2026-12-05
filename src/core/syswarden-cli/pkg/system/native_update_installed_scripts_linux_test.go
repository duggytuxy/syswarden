//go:build linux

package system

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNativeUpdateUndeclaredDEBScriptsAbsent(t *testing.T) {
	host, _ := nativeOpenRCFixture(t)
	directory := filepath.Join(host.root, "var/lib/dpkg/info")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	reader := &nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	const selected = "syswarden-base"
	plan := &nativePayloadObservationInputs{PackageName: selected, Format: packageFormatDEB}
	observe := func(scripts []nativeUpdateScript) (string, error) {
		return observeNativeInstalledScripts(reader, plan, true, scripts)
	}
	full := []nativeUpdateScript{{Name: "preinst"}, {Name: "postinst"}, {Name: "prerm"}, {Name: "postrm"}}
	for i, script := range full {
		full[i].Size = int64(len("installed\n"))
		full[i].SHA256 = apkTransitionDigest([]byte("installed\n"))
		nativeOpenRCWrite(t, host, "var/lib/dpkg/info/"+selected+"."+script.Name, "installed\n", 0755)
	}
	nativeOpenRCWrite(t, host, "var/lib/dpkg/info/syswarden.postrm", "independent\n", 0755)
	historical, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := observe(full); err != nil || got != apkTransitionDigest(historical) {
		t.Fatalf("four-script historical receipt changed: %s, %v", got, err)
	}
	for _, script := range full {
		t.Run(script.Name, func(t *testing.T) {
			declared := slices.DeleteFunc(slices.Clone(full), func(s nativeUpdateScript) bool { return s.Name == script.Name })
			name := selected + "." + script.Name
			if _, err := observe(declared); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("undeclared installed %s should be identified: %v", name, err)
			}
			if err := os.Remove(filepath.Join(directory, name)); err != nil {
				t.Fatal(err)
			}
			if _, err := observe(declared); err != nil {
				t.Fatal("original absent script", err)
			}
			nativeOpenRCWrite(t, host, "var/lib/dpkg/info/"+name, "installed\n", 0755)
		})
	}
	three := full[:3]
	stale := filepath.Join(directory, selected+".postrm")
	if err := os.Remove(stale); err != nil {
		t.Fatal(err)
	}
	original, err := observe(three)
	if err != nil {
		t.Fatal(err)
	}
	if stable, err := observe(three); err != nil || stable != original {
		t.Fatal("partial receipt changed between stable reads", err)
	}
	expected, err := json.Marshal(struct {
		Scripts []nativeUpdateScript `json:"scripts"`
		Absent  []string             `json:"absent"`
	}{three, []string{selected + ".postrm"}})
	if err != nil || original != apkTransitionDigest(expected) {
		t.Fatal("receipt did not include the confirmed postrm absence", err)
	}
	for _, script := range three {
		name := filepath.Join(directory, selected+"."+script.Name)
		before, err := os.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		nativeOpenRCWrite(t, host, "var/lib/dpkg/info/"+selected+"."+script.Name+".new", "installed\n", 0755)
		if err := os.Rename(name+".new", name); err != nil {
			t.Fatal(err)
		}
		after, err := os.Lstat(name)
		if err != nil || os.SameFile(before, after) {
			t.Fatal("fixture did not replace the script inode", err)
		}
	}
	if reinstalled, err := observe(three); err != nil || reinstalled != original {
		t.Fatal("identical reinstall changed the partial script receipt", err)
	}
	if err := os.Symlink("missing-script", stale); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(three); err == nil {
		t.Fatal("accepted dangling undeclared postrm")
	}
	if err := os.Remove(stale); err != nil {
		t.Fatal(err)
	}
	pinned, err := reader.directory("var/lib/dpkg/info")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pinned.Close(); err != nil {
			t.Error(err)
		}
	}()
	priorDirectory := reader.proofs["var/lib/dpkg/info/"]
	if err := os.Rename(directory, directory+".original"); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(three); err == nil {
		t.Fatal("accepted missing dpkg info directory as proof of script absence")
	}
	if err := os.Symlink("info.original", directory); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(three); err == nil {
		t.Fatal("accepted aliased dpkg info directory")
	}
	if err := os.Remove(directory); err != nil {
		t.Fatal(err)
	}
	for _, script := range three {
		nativeOpenRCWrite(t, host, "var/lib/dpkg/info/"+selected+"."+script.Name, "installed\n", 0755)
	}
	if err := revalidateDEBScriptDirectory(reader, priorDirectory); err == nil {
		t.Fatal("replacement directory passed revalidation of the pinned original")
	}
	if replaced, err := observe(three); err != nil || replaced != original {
		t.Fatal("fresh observation did not reproduce the same content receipt", err)
	}
	nativeOpenRCWrite(t, host, "var/lib/dpkg/info/"+selected+".prerm", "modified\n", 0755)
	if _, err := observe(three); err == nil {
		t.Fatal("accepted modified declared prerm under a partial inventory")
	}
}
