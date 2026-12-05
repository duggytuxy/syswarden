//go:build linux

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// This inert file exercises held-file mechanics. It is deliberately outside
// the independently admitted configuration profile; native guests test the
// actual signed configuration without copying distribution assets into source.
func apkStartupCustodyFixture(t *testing.T) (*apkRemovalLoaderFixture, string, []byte) {
	t.Helper()
	f := newAPKRemovalLoaderFixture(t, 0)
	for _, name := range []string{"etc/apk", "lib/apk", "etc/ssl"} {
		if err := os.Mkdir(filepath.Join(f.root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	p := nativeRPMQueryLogical(f.root, apkRemovalOpenSSLConfigurationPath)
	raw := []byte(strings.Repeat("#", 12411))
	if err := os.WriteFile(p, raw, 0644); err != nil {
		t.Fatal(err)
	} // #nosec G306 -- Exact native configuration permissions in a private fixture.
	if err := chmodSystemTestPathAt(f.root, systemFixtureRelative(t, f.root, p), 0644); err != nil {
		t.Fatal(err)
	}
	return f, p, raw
}

func TestAPKRemovalStartupRetainsConfigurationAndAbsences(t *testing.T) {
	f, _, raw := apkStartupCustodyFixture(t)
	loader := f.hold(t)
	objects, edges := len(loader.objects), len(loader.edges)
	config, err := retainAPKRemovalStartupConfiguration(t.Context(), loader, apkTransitionDigest(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !loader.absent["/etc/apk/config"] || !loader.absent["/lib/apk/config"] || len(loader.objects) != objects || len(loader.edges) != edges {
		t.Fatal("configuration retention changed the ELF graph or omitted option-file absence")
	}
	if err = loader.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	profile, err := bindAPKRemovalRuntimeProfile(apkRemovalProfileFixture())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = apkRemovalStartupDigest(profile, config); err == nil {
		t.Fatal("inert configuration gained distribution authority")
	}
	held := loader.files[apkRemovalOpenSSLConfigurationPath]
	if err = loader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = held.Stat(); err == nil {
		t.Fatal("configuration descriptor survived closure")
	}
}

func TestAPKRemovalStartupRefusesUnsupportedConfiguration(t *testing.T) {
	for _, kind := range []string{"apk-options", "fallback-options", "options-symlink", "missing", "symlink", "directory", "fifo", "writable", "hardlink", "wrong-size", "foreign-bytes", "parent-symlink", "parent-writable", "parent-missing", "cancelled", "nil-context"} {
		t.Run(kind, func(t *testing.T) {
			f, p, raw := apkStartupCustodyFixture(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			switch kind {
			case "apk-options":
				must(os.WriteFile(filepath.Join(f.root, "etc/apk/config"), []byte("no-commit-hooks\n"), 0600))
			case "fallback-options":
				must(os.WriteFile(filepath.Join(f.root, "lib/apk/config"), []byte("no-scripts\n"), 0600))
			case "options-symlink":
				must(os.Symlink("absent", filepath.Join(f.root, "etc/apk/config")))
			case "missing":
				must(os.Remove(p))
			case "symlink":
				must(os.Rename(p, p+".real"))
				must(os.Symlink("openssl.cnf.real", p))
			case "directory":
				must(os.Remove(p))
				must(os.Mkdir(p, 0700))
			case "fifo":
				must(os.Remove(p))
				must(unix.Mkfifo(p, 0600))
			case "writable":
				must(chmodSystemTestPathAt(f.root, systemFixtureRelative(t, f.root, p), 0666))
			case "hardlink":
				must(os.Link(p, p+".alias"))
			case "wrong-size":
				must(os.Truncate(p, 12410))
			case "foreign-bytes":
				changed := append([]byte(nil), raw...)
				changed[0] = '!'
				must(os.WriteFile(p, changed, 0600))
			case "parent-symlink":
				parent := filepath.Dir(p)
				must(os.Rename(parent, parent+".real"))
				must(os.Symlink("ssl.real", parent))
			case "parent-writable":
				must(chmodSystemTestPathAt(f.root, systemFixtureRelative(t, f.root, filepath.Dir(p)), 0777))
			case "parent-missing":
				must(os.Remove(filepath.Join(f.root, "lib/apk")))
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			}
			loader := f.hold(t)
			if _, err := retainAPKRemovalStartupConfiguration(ctx, loader, apkTransitionDigest(raw)); err == nil {
				t.Fatal("unsupported configuration admitted", kind)
			}
			if err := loader.Revalidate(t.Context()); err == nil {
				t.Fatal("failed extension remained reusable")
			}
		})
	}
}

func TestAPKRemovalStartupRefusesChangesPermanently(t *testing.T) {
	for _, kind := range []string{"options-appear", "fallback-appears", "transient-options", "config-replaced", "config-written-restored", "permissions", "directory-replaced"} {
		t.Run(kind, func(t *testing.T) {
			f, p, raw := apkStartupCustodyFixture(t)
			loader := f.hold(t)
			if _, err := retainAPKRemovalStartupConfiguration(t.Context(), loader, apkTransitionDigest(raw)); err != nil {
				t.Fatal(err)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "options-appear", "transient-options":
				options := filepath.Join(f.root, "etc/apk/config")
				must(os.WriteFile(options, []byte("no-commit-hooks\n"), 0600))
				if kind == "transient-options" {
					must(os.Remove(options))
				}
			case "fallback-appears":
				must(os.WriteFile(filepath.Join(f.root, "lib/apk/config"), []byte("no-scripts\n"), 0600))
			case "config-replaced":
				must(os.WriteFile(p+".new", raw, 0600))
				must(chmodSystemTestPathAt(f.root, systemFixtureRelative(t, f.root, p+".new"), 0644))
				must(os.Rename(p+".new", p))
			case "config-written-restored":
				changed := append([]byte(nil), raw...)
				changed[0] = '!'
				must(os.WriteFile(p, changed, 0600))
				must(os.WriteFile(p, raw, 0600))
			case "permissions":
				must(os.Chmod(p, 0600))
				must(chmodSystemTestPathAt(f.root, systemFixtureRelative(t, f.root, p), 0644))
			case "directory-replaced":
				parent := filepath.Dir(p)
				must(os.Rename(parent, parent+".old"))
				must(os.Mkdir(parent, 0700))
				must(os.WriteFile(p, raw, 0600))
			}
			if err := loader.Revalidate(t.Context()); err == nil {
				t.Fatal("changed configuration was admitted", kind)
			}
			if err := loader.Revalidate(t.Context()); err == nil {
				t.Fatal("change refusal was not latched")
			}
		})
	}
}

func TestAPKRemovalStartupProfileBindsConfigurationMetadata(t *testing.T) {
	profile, err := bindAPKRemovalRuntimeProfile(apkRemovalProfileFixture())
	if err != nil {
		t.Fatal(err)
	}
	golden := nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 23, Mode: unix.S_IFREG | 0644, UID: systemTestUID(t), GID: systemTestGID(t), Links: 1, Size: 12411}, SHA256: apkRemovalOpenSSLConfigurationSHA256}
	digest, err := apkRemovalStartupDigest(profile, golden)
	if err != nil || !validSHA256(digest) {
		t.Fatal(digest, err)
	}
	changed := golden
	changed.Identity.Inode++
	other, err := apkRemovalStartupDigest(profile, changed)
	if err != nil || other == digest {
		t.Fatal("host configuration identity was not bound", err)
	}
	for _, kind := range []string{"profile", "runtime", "digest", "size", "inode", "mode", "links", "uid", "gid"} {
		t.Run(kind, func(t *testing.T) {
			p, c := profile, golden
			switch kind {
			case "profile":
				p.Profile = "unreviewed"
			case "runtime":
				p.InputsSHA256 = ""
			case "digest":
				c.SHA256 = strings.Repeat("f", 64)
			case "size":
				c.Identity.Size++
			case "inode":
				c.Identity.Inode = 0
			case "mode":
				c.Identity.Mode = unix.S_IFLNK | 0644
			case "links":
				c.Identity.Links = 2
			case "uid":
				c.Identity.UID++
			case "gid":
				c.Identity.GID++
			}
			if _, err := apkRemovalStartupDigest(p, c); err == nil {
				t.Fatal("foreign startup profile admitted", kind)
			}
		})
	}
}

func TestAPKRemovalStartupConstructorRefusesSelfAttestedRuntime(t *testing.T) {
	f, _, _ := apkStartupCustodyFixture(t)
	if c, err := inspectAPKRemovalStartup(t.Context(), f.root, f.inputs); err == nil || c != nil {
		t.Fatal("inert self-attested runtime gained provenance", err)
	}
}
