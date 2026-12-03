//go:build linux

package system

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

type nativeRPMLoaderCustodyFixture struct {
	root    string
	runtime map[string]*os.File
	images  map[string]nativeRPMQueryImage
}

func nativeRPMLoaderLeafFixture(soname string) []byte {
	wire := nativeRPMELFInputsFixture()
	binary.LittleEndian.PutUint32(wire[64+112:], uint32(elf.PT_NULL))
	binary.LittleEndian.PutUint64(wire[0x220:], uint64(elf.DT_DEBUG))
	binary.LittleEndian.PutUint64(wire[0x230:], uint64(elf.DT_DEBUG))
	strings := "\x00" + soname + "\x00"
	copy(wire[0x400:], strings)
	binary.LittleEndian.PutUint64(wire[0x218:], uint64(len(strings)))
	binary.LittleEndian.PutUint64(wire[0x248:], 1)
	return wire
}

func newNativeRPMLoaderCustodyFixture(t *testing.T) *nativeRPMLoaderCustodyFixture {
	t.Helper()
	f := &nativeRPMLoaderCustodyFixture{root: t.TempDir(), runtime: map[string]*os.File{}, images: map[string]nativeRPMQueryImage{}}
	for _, name := range []string{"etc", "usr", "usr/bin", "usr/lib64"} {
		if err := os.Mkdir(filepath.Join(f.root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("usr/lib64", filepath.Join(f.root, "lib64")); err != nil {
		t.Fatal(err)
	}
	entry := nativeRPMELFInputsFixture()
	// Retain one real dependency edge plus the separate ELF interpreter edge.
	binary.LittleEndian.PutUint64(entry[0x230:], uint64(elf.DT_DEBUG))
	binary.LittleEndian.PutUint64(entry[0x240:], uint64(elf.DT_DEBUG))
	files := map[string][]byte{
		"/usr/bin/rpm":                    entry,
		"/usr/lib64/ld-linux-x86-64.so.2": nativeRPMLoaderLeafFixture("ld-linux-x86-64.so.2"),
		"/usr/lib64/libc-real.so.6":       nativeRPMLoaderLeafFixture("libc.so.6"),
		"/etc/ld.so.cache":                nativeRPMLoaderOrderedCacheFixture([]string{"libc.so.6"}),
	}
	for name, wire := range files {
		path := nativeRPMQueryLogical(f.root, name)
		if err := os.WriteFile(path, wire, 0755); err != nil { // #nosec G306 -- Inert ELF fixture with executable mode, confined to this test's private temporary root.
			t.Fatal(err)
		}
		if name == "/usr/bin/rpm" {
			continue
		}
		file, err := os.Open(path) // #nosec G304 -- Fixed fixture-map path resolved inside the private temporary root.
		if err != nil {
			t.Fatal(err)
		}
		f.runtime[name] = file
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		id, err := nativeRPMQueryInfo(info, systemTestUID(t), systemTestGID(t), false)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := nativeRPMQueryHash(file)
		if err != nil {
			t.Fatal(err)
		}
		f.images[name] = nativeRPMQueryImage{name, id, digest}
	}
	if err := os.Symlink("libc-real.so.6", filepath.Join(f.root, "usr/lib64/libc.so.6")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, file := range f.runtime {
			_ = file.Close()
		}
	})
	return f
}

func (f *nativeRPMLoaderCustodyFixture) inspect(t *testing.T) *nativeRPMCLILoaderCustody {
	t.Helper()
	c, err := inspectRetainedNativeRPMLoader(context.Background(), f.root, systemTestUID(t), systemTestGID(t), f.runtime, f.images)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (f *nativeRPMLoaderCustodyFixture) requireBorrowedOpen(t *testing.T) {
	t.Helper()
	for name, file := range f.runtime {
		if _, err := file.Stat(); err != nil {
			t.Fatal("loader closed a borrowed descriptor", name, err)
		}
	}
}

func TestNativeRPMLoaderCustodyBuildsRetainedGraph(t *testing.T) {
	f := newNativeRPMLoaderCustodyFixture(t)
	c := f.inspect(t)
	if len(c.objects) != 3 || len(c.edges) != 2 || len(c.aliases) != 2 || len(c.borrowed) != 3 {
		t.Fatal("finite native graph is incomplete", len(c.objects), len(c.edges), len(c.aliases), len(c.borrowed))
	}
	if err := c.revalidateInputs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Revalidate(context.Background()); err == nil {
		t.Fatal("component inspection acquired native consumer authority")
	}
	for name, file := range c.borrowed {
		if file != f.runtime[name] {
			t.Fatal("runtime descriptor was copied or substituted", name)
		}
	}
	entry := c.entry
	alias := c.aliases["/lib64"].file
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal("loader close was not idempotent", err)
	}
	f.requireBorrowedOpen(t)
	if _, err := entry.Stat(); err == nil {
		t.Fatal("owned entry remained open")
	}
	if _, err := alias.Stat(); err == nil {
		t.Fatal("owned alias remained open")
	}
	for name, parent := range c.parents {
		if _, err := parent.file.Stat(); err == nil {
			t.Fatal("owned directory descriptor remained open", name)
		}
		if _, err := parent.root.Stat("."); err == nil {
			t.Fatal("owned directory root remained open", name)
		}
	}
}

func TestNativeRPMLoaderCustodyRefusesEqualByteReplacement(t *testing.T) {
	for _, name := range []string{"/usr/bin/rpm", "/usr/lib64/libc-real.so.6"} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			f := newNativeRPMLoaderCustodyFixture(t)
			c := f.inspect(t)
			path := c.path(name)
			wire, err := os.ReadFile(path) // #nosec G304 -- One of two fixed fixture paths inside the private temporary root.
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path+".replacement", wire, 0755); err != nil { // #nosec G306 G703 -- Exact fixed-path replacement in the private fixture; executable mode must match the original.
				t.Fatal(err)
			}
			if err := os.Rename(path+".replacement", path); err != nil {
				t.Fatal(err)
			}
			file, image := c.borrowed[name], c.images[name]
			if name == "/usr/bin/rpm" {
				file, image = c.entry, c.entryImage
			}
			// The exact file check must reject even independently of the watch.
			if err := c.checkFile(name, file, image); err == nil {
				t.Fatal("equal bytes replaced a retained inode")
			}
			if err := c.revalidateInputs(context.Background()); err == nil {
				t.Fatal("replacement remained valid under constructor custody")
			}
			f.requireBorrowedOpen(t)
		})
	}
}

func TestNativeRPMLoaderCustodyRefusesAliasReplacement(t *testing.T) {
	for _, name := range []string{"/lib64", "/usr/lib64/libc.so.6"} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			f := newNativeRPMLoaderCustodyFixture(t)
			c := f.inspect(t)
			alias := c.aliases[name]
			if err := os.Remove(c.path(name)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(alias.target, c.path(name)); err != nil {
				t.Fatal(err)
			}
			if err := c.checkAlias(name, alias); err == nil {
				t.Fatal("equal target bytes replaced a retained link inode")
			}
			if err := c.revalidateInputs(context.Background()); err == nil {
				t.Fatal("replacement alias remained valid")
			}
		})
	}
}

func TestNativeRPMLoaderCustodyRefusesUnsupportedAliases(t *testing.T) {
	for _, target := range []string{"/usr/lib64/libc-real.so.6", "../lib64/libc-real.so.6", "libc.so.6", "second-link.so.6"} {
		t.Run(target, func(t *testing.T) {
			f := newNativeRPMLoaderCustodyFixture(t)
			name := filepath.Join(f.root, "usr/lib64/libc.so.6")
			if err := os.Remove(name); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, name); err != nil {
				t.Fatal(err)
			}
			if target == "second-link.so.6" {
				if err := os.Symlink("libc-real.so.6", filepath.Join(f.root, "usr/lib64/second-link.so.6")); err != nil {
					t.Fatal(err)
				}
			}
			c, err := inspectRetainedNativeRPMLoader(context.Background(), f.root, systemTestUID(t), systemTestGID(t), f.runtime, f.images)
			if err == nil || c != nil {
				if c != nil {
					_ = c.Close()
				}
				t.Fatal("unreviewed alias target was admitted", target, err)
			}
			f.requireBorrowedOpen(t)
		})
	}
}

func TestNativeRPMLoaderCustodyRefusesInputMutation(t *testing.T) {
	for _, change := range []string{"borrowed-bytes", "cache-bytes", "preload", "hwcaps", "closed-watch", "closed-borrowed"} {
		t.Run(change, func(t *testing.T) {
			f := newNativeRPMLoaderCustodyFixture(t)
			c := f.inspect(t)
			switch change {
			case "borrowed-bytes":
				if err := os.WriteFile(c.path("/usr/lib64/libc-real.so.6"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cache-bytes":
				if err := os.WriteFile(c.path("/etc/ld.so.cache"), nativeRPMLoaderOrderedCacheFixture([]string{"libmissing.so.6"}), 0600); err != nil {
					t.Fatal(err)
				}
			case "preload":
				if err := os.WriteFile(c.path("/etc/ld.so.preload"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "hwcaps":
				if err := os.Mkdir(c.path("/usr/lib64/glibc-hwcaps"), 0700); err != nil {
					t.Fatal(err)
				}
			case "closed-watch":
				if err := unix.Close(c.watch); err != nil {
					t.Fatal(err)
				}
				// No descriptor allocation occurs before the refusal. Prevent a
				// later cleanup from closing a reused numeric descriptor.
				defer func() { c.watch = -1 }()
			case "closed-borrowed":
				if err := f.runtime["/usr/lib64/libc-real.so.6"].Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.revalidateInputs(context.Background()); err == nil {
				t.Fatal("changed loader input remained valid", change)
			}
		})
	}
}

func TestNativeRPMLoaderCustodyRefusesMissingGraphEdge(t *testing.T) {
	for _, change := range []string{"missing-runtime-proof", "unresolved-transitive-edge", "soname-collision"} {
		t.Run(change, func(t *testing.T) {
			f := newNativeRPMLoaderCustodyFixture(t)
			name := "/usr/lib64/libc-real.so.6"
			if change == "missing-runtime-proof" {
				delete(f.images, name)
			} else {
				wire := nativeRPMLoaderLeafFixture("ld-linux-x86-64.so.2")
				if change == "unresolved-transitive-edge" {
					wire = nativeRPMLoaderLeafFixture("libc.so.6")
					strings := "\x00libc.so.6\x00libx.so.6\x00"
					copy(wire[0x400:], strings)
					binary.LittleEndian.PutUint64(wire[0x218:], uint64(len(strings)))
					binary.LittleEndian.PutUint64(wire[0x220:], uint64(elf.DT_NEEDED))
					binary.LittleEndian.PutUint64(wire[0x228:], 11)
				}
				if err := os.WriteFile(nativeRPMQueryLogical(f.root, name), wire, 0600); err != nil {
					t.Fatal(err)
				}
				file := f.runtime[name]
				info, err := file.Stat()
				if err != nil {
					t.Fatal(err)
				}
				id, err := nativeRPMQueryInfo(info, systemTestUID(t), systemTestGID(t), false)
				if err != nil {
					t.Fatal(err)
				}
				digest, err := nativeRPMQueryHash(file)
				if err != nil {
					t.Fatal(err)
				}
				f.images[name] = nativeRPMQueryImage{name, id, digest}
			}
			c, err := inspectRetainedNativeRPMLoader(context.Background(), f.root, systemTestUID(t), systemTestGID(t), f.runtime, f.images)
			if err == nil || c != nil {
				if c != nil {
					_ = c.Close()
				}
				t.Fatal("unresolved dependency graph was admitted", change, err)
			}
			f.requireBorrowedOpen(t)
		})
	}
}
