//go:build linux

package sshpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSSHQualifiedBuildManifest(t *testing.T) {
	var manifest sshQualifiedManifest
	if err := json.Unmarshal(sshQualifiedDebian13Manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Files) != 25 || manifest.Files["/usr/sbin/sshd"].SHA256 != "379c5c895b2728e249acd62417cc1388245af3da2ed1cba2e407deae40c32f9d" {
		t.Fatal("qualified vendor daemon differs")
	}
	for name, file := range manifest.Files {
		if !strings.HasPrefix(name, "/usr/") || !lowerDigest.MatchString(file.SHA256) || file.Package == "" || file.Version == "" {
			t.Fatal("incomplete vendor file", name)
		}
	}
	q := &sshQualifiedBuild{manifest: manifest}
	for input, want := range map[string]string{"/lib64/ld-linux-x86-64.so.2": sshQualifiedLoader, "/lib/x86_64-linux-gnu/libcrypto.so.3": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", "/lib/x86_64-linux-gnu/libpam.so.0": "/usr/lib/x86_64-linux-gnu/libpam.so.0.85.1"} {
		if got := q.canonicalLibrary(input); got != want {
			t.Fatal(input, got, want)
		}
	}
}

func TestSSHQualifiedInputsRefuseDynamicExtensions(t *testing.T) {
	valid := []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=/root", "USER=root", "RUNTIME_DIRECTORY=/run/sshd", "INVOCATION_ID=" + strings.Repeat("a", 32)}
	if err := qualifySSHEnvironment(valid); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"LD_PRELOAD=/tmp/plugin.so", "LD_LIBRARY_PATH=/tmp", "GLIBC_TUNABLES=glibc.cpu.hwcaps=AVX2", "OPENSSL_CONF=/tmp/openssl.cnf", "OPENSSL_MODULES=/tmp", "LISTEN_FDS=1", "SSHD_OPTS=-f /tmp/config", "LANG=C", "UNKNOWN=", "HOME=/tmp", "RUNTIME_DIRECTORY=/tmp", "bad"} {
		t.Run(strings.SplitN(extra, "=", 2)[0]+extra, func(t *testing.T) {
			candidate := append(append([]string{}, valid...), extra)
			if qualifySSHEnvironment(candidate) == nil {
				t.Fatal("unqualified environment accepted")
			}
		})
	}
	if qualifySSHEnvironment([]string{"RUNTIME_DIRECTORY=/tmp"}) == nil || qualifySSHEnvironment([]string{"RUNTIME_DIRECTORY=/run/sshd:/tmp"}) == nil {
		t.Fatal("alternate systemd runtime directory accepted")
	}
	minimal := []byte("passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
	if err := qualifySSHNameServices(minimal); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"passwd: files systemd\n", "hosts: files dns\n", "group: files\n", "invalid\n", "custom: files\n"} {
		if qualifySSHNameServices(append(append([]byte{}, minimal...), extra...)) == nil {
			t.Fatal("dynamic or ambiguous NSS accepted", extra)
		}
	}
	f := newInventoryFixture(t, includeDropIns)
	if build, err := pinSSHQualifiedBuild(context.Background(), f.root, os.Geteuid()); err == nil || build != nil {
		if build != nil {
			_ = build.Close()
		}
		t.Fatal("unqualified fixture filesystem accepted")
	}
}

func TestSSHResourcesCustodyRefusesWriterAndABA(t *testing.T) {
	for _, scenario := range []string{"writer", "directory-aba"} {
		t.Run(scenario, func(t *testing.T) {
			f := sshResourcesFixture(t)
			r, err := ownSSHProcessResources(context.Background(), sshResourcesRoot(t, f), os.Geteuid(), true)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if scenario == "writer" {
				fd, err := unix.Open(f.path("/usr/bin/sshd"), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if fd >= 0 {
					_ = unix.Close(fd)
				}
				if !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("retained image did not deny writer", err)
				}
			} else {
				temporary := f.path("/usr/bin/temporary-input")
				if err := os.WriteFile(temporary, []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(temporary); err != nil {
					t.Fatal(err)
				}
			}
			first, repeated := r.recheck(), r.recheck()
			if first == nil || repeated == nil {
				t.Fatal("interrupted helper custody was revived")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(f.path("/usr/bin/sshd"), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal("writer remained blocked after resource closure", err)
			}
			_ = unix.Close(fd)
		})
	}
}
