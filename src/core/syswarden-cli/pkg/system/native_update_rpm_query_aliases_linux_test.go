//go:build linux

package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeRPMQueryBytecodeAliasesAreCompleteAndSourceBound(t *testing.T) {
	for _, variant := range []string{"two", "three", "hidden", "missing-source", "source-alias", "wrong-tag", "metadata-drift", "outside-family", "excessive"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "const.py")
			first := filepath.Join(root, "const.pyc")
			if err := os.WriteFile(source, []byte("VERSION = 'synthetic graph fixture'\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(first, []byte("synthetic graph bytes; not interpreter bytecode"), 0600); err != nil {
				t.Fatal(err)
			}
			second := filepath.Join(root, "const.opt-1.pyc")
			if err := os.Link(first, second); err != nil {
				t.Fatal(err)
			}
			paths := []string{first, second}
			if variant == "three" || variant == "excessive" {
				third := filepath.Join(root, "const.opt-2.pyc")
				if err := os.Link(first, third); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, third)
			}
			if variant == "hidden" || variant == "excessive" {
				if err := os.Link(first, filepath.Join(root, "hidden")); err != nil {
					t.Fatal(err)
				}
			}
			const directory = "/usr/lib/python3.12/site-packages/dnf/"
			const family = directory + "__pycache__/const.cpython-312"
			suffixes := []string{".pyc", ".opt-1.pyc", ".opt-2.pyc"}
			inputs := []nativeRPMQueryImage{}
			for i, path := range paths {
				f, err := os.Open(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				info, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}
				id, err := nativeRPMQueryRuntimeInfo(family+suffixes[i], info, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
				if variant == "excessive" {
					if cleanupErr := f.Close(); cleanupErr != nil {
						t.Error("private fixture cleanup:", cleanupErr)
					}
					if err == nil {
						t.Fatal("excessive runtime hardlinks admitted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := nativeRPMQueryInfo(info, uint32(os.Geteuid()), uint32(os.Getegid()), false); err == nil { // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
					t.Fatal("runtime alias exception leaked into source database admission")
				}
				digest, err := nativeRPMQueryHash(f)
				if cleanupErr := f.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
				if err != nil {
					t.Fatal(err)
				}
				inputs = append(inputs, nativeRPMQueryImage{Path: family + suffixes[i], Identity: id, SHA256: digest})
			}
			f, err := os.Open(source) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			id, err := nativeRPMQueryInfo(info, uint32(os.Geteuid()), uint32(os.Getegid()), false) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			if err != nil {
				t.Fatal(err)
			}
			digest, err := nativeRPMQueryHash(f)
			if cleanupErr := f.Close(); cleanupErr != nil {
				t.Error("private fixture cleanup:", cleanupErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			inputs = append(inputs, nativeRPMQueryImage{Path: directory + "const.py", Identity: id, SHA256: digest})
			switch variant {
			case "missing-source":
				inputs = inputs[:len(inputs)-1]
			case "source-alias":
				inputs[len(inputs)-1].Identity.Links = 2
			case "wrong-tag":
				inputs[1].Path = directory + "__pycache__/const.cpython-311.opt-1.pyc"
			case "metadata-drift":
				inputs[1].Identity.Changed++
			case "outside-family":
				inputs[1].Path = "/opt/const.cpython-312.opt-1.pyc"
			}
			err = validateNativeRPMQueryAliasGraph(inputs)
			if variant == "two" || variant == "three" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("incomplete or changed runtime alias graph admitted")
			}
		})
	}
}
