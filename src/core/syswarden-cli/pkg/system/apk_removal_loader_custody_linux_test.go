//go:build linux

package system

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

func apkRemovalLoaderObjectFixture(interpreter, soname string, needed ...string) []byte {
	wire := nativeRPMELFInputsFixture()
	clear(wire[0x200:0x300])
	clear(wire[0x300:0x400])
	clear(wire[0x400:0x800])
	if interpreter == "" {
		binary.LittleEndian.PutUint32(wire[64+112:], uint32(elf.PT_NULL))
	} else {
		copy(wire[0x300:], interpreter+"\x00")
		for _, offset := range []int{64 + 112 + 32, 64 + 112 + 40} {
			binary.LittleEndian.PutUint64(wire[offset:], uint64(len(interpreter)+1))
		}
	}
	table := []byte{0}
	entries := [][2]uint64{{uint64(elf.DT_STRTAB), 0x400400}, {uint64(elf.DT_STRSZ), 0}}
	for _, name := range needed {
		entries = append(entries, [2]uint64{uint64(elf.DT_NEEDED), uint64(len(table))})
		table = append(table, []byte(name+"\x00")...)
	}
	if soname != "" {
		entries = append(entries, [2]uint64{uint64(elf.DT_SONAME), uint64(len(table))})
		table = append(table, []byte(soname+"\x00")...)
	}
	entries[1][1] = uint64(len(table))
	copy(wire[0x400:], table)
	for index, pair := range entries {
		binary.LittleEndian.PutUint64(wire[0x200+16*index:], pair[0])
		binary.LittleEndian.PutUint64(wire[0x208+16*index:], pair[1])
	}
	return wire
}

type apkRemovalLoaderFixture struct {
	root   string
	inputs []apkRemovalRuntimeBinding
}

func newAPKRemovalLoaderFixture(t *testing.T, local int) *apkRemovalLoaderFixture {
	t.Helper()
	f := &apkRemovalLoaderFixture{root: t.TempDir()}
	dirs := []string{"etc", "sbin", "lib", "usr", "usr/lib"}
	if local >= 1 {
		dirs = append(dirs, "usr/local")
	}
	if local >= 2 {
		dirs = append(dirs, "usr/local/lib")
	}
	for _, d := range dirs {
		if e := os.Mkdir(filepath.Join(f.root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	files := map[string][]byte{
		"/sbin/apk":                  apkRemovalLoaderObjectFixture("/lib/ld-musl-x86_64.so.1", "", "libexample.so.1", "libc.musl-x86_64.so.1"),
		"/lib/ld-musl-x86_64.so.1":   apkRemovalLoaderObjectFixture("", ""),
		"/usr/lib/libexample.so.1.0": apkRemovalLoaderObjectFixture("", "libexample.so.1", "libc.musl-x86_64.so.1"),
	}
	for name, raw := range files {
		p := nativeRPMQueryLogical(f.root, name)
		if e := os.WriteFile(p, raw, 0755); e != nil {
			t.Fatal(e)
		} // #nosec G306 -- Inert ELF bytes in a private fixture; executable mode is part of the loader contract.
		info, e := os.Stat(p)
		if e != nil {
			t.Fatal(e)
		}
		f.inputs = append(f.inputs, apkRemovalRuntimeBinding{name, nativeActivationRuntimeFile{apkTransitionStat(info.Sys().(*syscall.Stat_t)), apkTransitionDigest(raw)}})
	}
	sort.Slice(f.inputs, func(i, j int) bool { return f.inputs[i].Path < f.inputs[j].Path })
	if e := os.Symlink("libexample.so.1.0", nativeRPMQueryLogical(f.root, "/usr/lib/libexample.so.1")); e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *apkRemovalLoaderFixture) hold(t *testing.T) *apkRemovalLoaderCustody {
	t.Helper()
	c, e := inspectAPKRemovalLoader(t.Context(), f.root, f.inputs)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := c.Close(); e != nil {
			t.Error(e)
		}
	})
	return c
}

func TestAPKRemovalLoaderCustodyBindsMuslSearch(t *testing.T) {
	for _, local := range []int{0, 1, 2} {
		t.Run([]string{"local-absent", "local-lib-absent", "local-lib-present"}[local], func(t *testing.T) {
			f := newAPKRemovalLoaderFixture(t, local)
			c := f.hold(t)
			digest, e := apkRemovalRuntimeBindingsDigest(f.inputs)
			if e != nil || c.inputsSHA256 != digest || len(c.objects) != 3 || len(c.files) != 3 || len(c.edges) != 4 {
				t.Fatal("loader graph lost its exact inputs", c.edges, e)
			}
			wanted := apkRemovalLoaderEdge{"/sbin/apk", "libexample.so.1", "/usr/lib/libexample.so.1", "/usr/lib/libexample.so.1.0"}
			found := false
			for _, edge := range c.edges {
				found = found || edge == wanted
			}
			if !found {
				t.Fatal("loader omitted the held alias and search decision")
			}
			if !c.absent["/lib/libexample.so.1"] || !c.absent["/etc/ld-musl-x86_64.path"] {
				t.Fatal("loader omitted an earlier search or override absence")
			}
			if e = c.Revalidate(t.Context()); e != nil {
				t.Fatal(e)
			}
			var owned []*os.File
			for _, p := range c.files {
				owned = append(owned, p)
			}
			for _, a := range c.aliases {
				owned = append(owned, a.File)
			}
			for _, p := range c.parents {
				owned = append(owned, p.file)
			}
			if e = c.Close(); e != nil {
				t.Fatal(e)
			}
			for _, p := range owned {
				if _, e = p.Stat(); e == nil {
					t.Fatal("loader retained an owned descriptor after closure")
				}
			}
			if e = c.Revalidate(t.Context()); e == nil {
				t.Fatal("closed loader custody was reusable")
			}
		})
	}
}

func TestAPKRemovalLoaderCustodyRefusesChangedInputsPermanently(t *testing.T) {
	for _, kind := range []string{"file-replaced", "file-modified", "alias-replaced", "earlier-search", "override", "transient-membership", "directory-replaced", "mode", "cancelled", "nil-context"} {
		t.Run(kind, func(t *testing.T) {
			f := newAPKRemovalLoaderFixture(t, 2)
			c := f.hold(t)
			library := nativeRPMQueryLogical(f.root, "/usr/lib/libexample.so.1.0")
			alias := nativeRPMQueryLogical(f.root, "/usr/lib/libexample.so.1")
			read := func(p string) []byte {
				b, e := readSystemTestFileAt(f.root, systemFixtureRelative(t, f.root, p))
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			write := func(p string, b []byte) {
				if e := os.WriteFile(p, b, 0755); e != nil {
					t.Fatal(e)
				}
			} // #nosec G306 -- Mutation control for one private inert ELF fixture.
			remove := func(p string) {
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "file-replaced":
				write(library+".new", read(library))
				if e := os.Rename(library+".new", library); e != nil {
					t.Fatal(e)
				}
			case "file-modified":
				b := read(library)
				b[len(b)-1] ^= 1
				write(library, b)
			case "alias-replaced":
				remove(alias)
				if e := os.Symlink("libexample.so.1.0", alias); e != nil {
					t.Fatal(e)
				}
			case "earlier-search":
				write(nativeRPMQueryLogical(f.root, "/lib/libexample.so.1"), read(library))
			case "override":
				write(nativeRPMQueryLogical(f.root, "/etc/ld-musl-x86_64.path"), []byte("/tmp\n"))
			case "transient-membership":
				p := nativeRPMQueryLogical(f.root, "/usr/local/lib/transient")
				write(p, []byte("transient"))
				remove(p)
			case "directory-replaced":
				p := nativeRPMQueryLogical(f.root, "/usr/local/lib")
				if e := os.Rename(p, p+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e := os.Chmod(library, 0777); e != nil {
					t.Fatal(e)
				} // #nosec G302 -- Deliberate unsafe-mode refusal control under a private test root.
			case "nil-context":
				if e := c.Revalidate(nil); e == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
					t.Fatal("missing revalidation context was accepted")
				}
			case "cancelled":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if e := c.Revalidate(ctx); e == nil {
					t.Fatal("cancelled custody remained usable")
				}
			}
			if e := c.Revalidate(t.Context()); e == nil {
				t.Fatal("loader accepted the changed input", kind)
			}
			if e := c.Revalidate(t.Context()); e == nil {
				t.Fatal("loader forgot its refusal after draining change events", kind)
			}
		})
	}
}

func TestAPKRemovalLoaderCustodyRefusesUnboundSearch(t *testing.T) {
	for _, kind := range []string{"foreign-hash", "foreign-inode", "unbound-shadow", "search-override", "absolute-alias", "chained-alias", "alias-loop", "unsafe-file", "unsafe-directory", "missing-input", "unused-input", "missing-interpreter", "entry-alias", "nil-context"} {
		t.Run(kind, func(t *testing.T) {
			f := newAPKRemovalLoaderFixture(t, 2)
			library := nativeRPMQueryLogical(f.root, "/usr/lib/libexample.so.1.0")
			alias := nativeRPMQueryLogical(f.root, "/usr/lib/libexample.so.1")
			switch kind {
			case "foreign-hash":
				f.inputs[0].File.SHA256 = strings.Repeat("a", 64)
			case "foreign-inode":
				f.inputs[0].File.Identity.Inode++
			case "unbound-shadow":
				b, e := readSystemTestFileAt(f.root, systemFixtureRelative(t, f.root, library))
				if e != nil {
					t.Fatal(e)
				}
				if e = writeSystemTestFileAt(f.root, "lib/libexample.so.1", b, 0755); e != nil {
					t.Fatal(e)
				}
			case "search-override":
				if e := os.WriteFile(nativeRPMQueryLogical(f.root, "/etc/ld-musl-x86_64.path"), []byte("/usr/lib\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "absolute-alias", "chained-alias", "alias-loop":
				if e := os.Remove(alias); e != nil {
					t.Fatal(e)
				}
				target := "/usr/lib/libexample.so.1.0"
				if kind == "alias-loop" {
					target = "libexample.so.1"
				}
				if kind == "chained-alias" {
					target = "intermediate"
					if e := os.Symlink("libexample.so.1.0", filepath.Join(filepath.Dir(alias), target)); e != nil {
						t.Fatal(e)
					}
				}
				if e := os.Symlink(target, alias); e != nil {
					t.Fatal(e)
				}
			case "unsafe-file":
				if e := os.Chmod(library, 0777); e != nil {
					t.Fatal(e)
				} // #nosec G302 -- Deliberate unsafe fixture input.
			case "unsafe-directory":
				if e := os.Chmod(filepath.Dir(library), 0777); e != nil {
					t.Fatal(e)
				} // #nosec G302 -- Deliberate unsafe fixture directory.
			case "missing-input":
				f.inputs = f.inputs[:len(f.inputs)-1]
			case "unused-input":
				extra := f.inputs[len(f.inputs)-1]
				extra.Path = "/usr/lib/unused.so"
				f.inputs = append(f.inputs, extra)
			case "missing-interpreter":
				if e := os.Remove(nativeRPMQueryLogical(f.root, "/lib/ld-musl-x86_64.so.1")); e != nil {
					t.Fatal(e)
				}
			case "entry-alias":
				p := nativeRPMQueryLogical(f.root, "/sbin/apk")
				if e := os.Rename(p, p+"-real"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink("apk-real", p); e != nil {
					t.Fatal(e)
				}
			}
			ctx := t.Context()
			if kind == "nil-context" {
				ctx = nil
			}
			c, e := inspectAPKRemovalLoader(ctx, f.root, f.inputs)
			if c != nil {
				_ = c.Close()
			}
			if e == nil {
				t.Fatal("unbound loader search was accepted", kind)
			}
		})
	}
}

func TestAPKRemovalLoaderCustodyRefusesUnsupportedELFGraph(t *testing.T) {
	for _, kind := range []string{"wrong-soname", "reserved-self-alias", "search-rpath", "second-interpreter"} {
		t.Run(kind, func(t *testing.T) {
			f := newAPKRemovalLoaderFixture(t, 2)
			name := "/usr/lib/libexample.so.1.0"
			raw := apkRemovalLoaderObjectFixture("", "libexample.so.1", "libc.musl-x86_64.so.1")
			switch kind {
			case "wrong-soname":
				raw = apkRemovalLoaderObjectFixture("", "different.so.1", "libc.musl-x86_64.so.1")
			case "reserved-self-alias":
				raw = apkRemovalLoaderObjectFixture("", "libexample.so.1", "libdl.so.2")
			case "search-rpath":
				binary.LittleEndian.PutUint64(raw[0x240:], uint64(elf.DT_RPATH))
				binary.LittleEndian.PutUint64(raw[0x248:], 1)
			case "second-interpreter":
				raw = apkRemovalLoaderObjectFixture("/lib/ld-musl-x86_64.so.1", "libexample.so.1", "libc.musl-x86_64.so.1")
			}
			actual := nativeRPMQueryLogical(f.root, name)
			if e := os.WriteFile(actual, raw, 0755); e != nil {
				t.Fatal(e)
			} // #nosec G306 -- Independently bound inert ELF refusal input in a private fixture.
			info, e := os.Stat(actual)
			if e != nil {
				t.Fatal(e)
			}
			for i := range f.inputs {
				if f.inputs[i].Path == name {
					f.inputs[i].File = nativeActivationRuntimeFile{apkTransitionStat(info.Sys().(*syscall.Stat_t)), apkTransitionDigest(raw)}
				}
			}
			c, e := inspectAPKRemovalLoader(t.Context(), f.root, f.inputs)
			if c != nil {
				_ = c.Close()
			}
			if e == nil {
				t.Fatal("unsupported but byte-bound ELF graph admitted", kind)
			}
		})
	}
}
