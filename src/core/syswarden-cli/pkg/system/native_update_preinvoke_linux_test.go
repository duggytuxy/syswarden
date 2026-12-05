//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeInstallAdmissionRequiresHealthySameIdentityAndExactUnmixedCandidate(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, kind := range []string{"approved", "unapproved", "fresh", "unrelated", "mixed", "second-product", "conversion", "half-configured", "unpacked", "reinstreq", "hold", "alternate-root", "changed-registration", "missing-archive"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				raw := name + "\tinstall ok installed\t5.00.0\tamd64\n"
				args := []string{"dpkg", "--status-fd", "8", "--install", "/candidate.deb"}
				other := "syswarden"
				if name == other {
					other = "syswarden-base"
				}
				switch kind {
				case "fresh":
					raw = "unrelated\tinstall ok installed\t1\tamd64\n"
				case "half-configured", "unpacked":
					raw = strings.Replace(raw, "ok installed", "ok "+kind, 1)
				case "reinstreq":
					raw = strings.Replace(raw, " ok ", " reinstreq ", 1)
				case "hold":
					raw = strings.Replace(raw, "install ok", "hold ok", 1)
				case "mixed", "second-product":
					args = append(args, "/second.deb")
				case "alternate-root":
					args = append(args, "--root=/other")
				}
				queried, classifications, authorized := 0, 0, 0
				read := func(context.Context, string, ...string) ([]byte, error) {
					queried++
					if kind == "changed-registration" && queried == 2 {
						return []byte(strings.Replace(raw, "install ok", "purge ok", 1)), nil
					}
					return []byte(raw), nil
				}
				classify := func(path string) (string, error) {
					classifications++
					if kind == "fresh" {
						t.Fatal("fresh install attempted source replacement admission")
					}
					if kind == "missing-archive" {
						return "", os.ErrNotExist
					}
					if kind == "unrelated" || kind == "mixed" && path == "/second.deb" {
						return "unrelated", nil
					}
					if kind == "conversion" || kind == "second-product" && path == "/second.deb" {
						return other, nil
					}
					return name, nil
				}
				refusal := errors.New("synthetic original coordinator absent")
				authorize := func(source nativeDEBRegistration, product, path string) error {
					authorized++
					if source.Name != name || product != name || path != "/candidate.deb" {
						t.Fatal(source, product, path)
					}
					if kind == "unapproved" {
						return refusal
					}
					return nil
				}
				err := nativeAdmissionInstallWith(t.Context(), args, read, classify, authorize)
				allowed := kind == "approved" || kind == "fresh" || kind == "unrelated"
				if (err == nil) != allowed {
					t.Fatal(kind, err)
				}
				want := 0
				if kind == "approved" || kind == "unapproved" || kind == "changed-registration" {
					want = 1
				}
				if authorized != want {
					t.Fatal("unexpected authority callback", kind, authorized)
				}
				if kind == "fresh" && classifications != 0 {
					t.Fatal("fresh archive parsed")
				}
				if kind == "unapproved" && !errors.Is(err, refusal) {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestNativeInstallAdmissionReconfigurationDoesNotAcquireReplacementAuthority(t *testing.T) {
	read := func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("non-install command inspected source")
		return nil, nil
	}
	classify := func(string) (string, error) { t.Fatal("non-install command parsed archive"); return "", nil }
	authorize := func(nativeDEBRegistration, string, string) error {
		t.Fatal("non-install command acquired authority")
		return nil
	}
	for _, args := range [][]string{{"dpkg", "--configure", "syswarden"}, {"dpkg", "--remove", "syswarden"}, {"dpkg", "--triggers-only", "syswarden"}, {"dpkg", "--audit"}} {
		if err := nativeAdmissionInstallWith(t.Context(), args, read, classify, authorize); err != nil {
			t.Fatal(args, err)
		}
	}
}

func TestNativeAdmissionArchiveClassificationPinsReadDescriptorAndRejectsProductAliases(t *testing.T) {
	for _, kind := range []string{"product", "unrelated", "product-symlink", "unrelated-symlink", "changed", "replaced", "malformed", "relative-product"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			name := filepath.Join(root, "candidate.deb")
			if err := os.WriteFile(name, []byte("synthetic archive bytes\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(kind, "symlink") {
				link := filepath.Join(root, "alias.deb")
				if err := os.Symlink(name, link); err != nil {
					t.Fatal(err)
				}
				name = link
			}
			query := func(_ context.Context, program string, args ...string) ([]byte, error) {
				if program != "/usr/bin/dpkg-deb" || len(args) != 3 || args[0] != "--field" || args[2] != "Package" || !strings.HasPrefix(args[1], "/proc/") {
					t.Fatal(program, args)
				}
				if content, err := os.ReadFile(args[1]); err != nil || string(content) != "synthetic archive bytes\n" {
					t.Fatal("query lost pinned descriptor", err)
				}
				if kind == "changed" {
					if err := os.WriteFile(name, []byte("changed archive bytes\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "replaced" {
					if err := os.Rename(name, name+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(name, []byte("synthetic archive bytes\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "malformed" {
					return []byte("syswarden\nforeign\n"), nil
				}
				if strings.HasPrefix(kind, "unrelated") {
					return []byte("unrelated\n"), nil
				}
				return []byte("syswarden\n"), nil
			}
			if kind == "relative-product" {
				cwd, err := os.Getwd()
				if err != nil {
					t.Fatal(err)
				}
				name, err = filepath.Rel(cwd, name)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := nativeAdmissionClassifyArchiveWith(t.Context(), apkNativeProcess{PID: os.Getpid()}, name, query)
			allowed := kind == "product" || strings.HasPrefix(kind, "unrelated")
			if (err == nil) != allowed {
				t.Fatal(kind, got, err)
			}
		})
	}
}

func TestNativeAdmissionExecutionGateRequiresCanonicalBytes(t *testing.T) {
	digest := strings.Repeat("a", 64)
	raw, err := nativeUpdateGate(digest)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := nativeAdmissionExecutionDigest(raw); err != nil || got != digest {
		t.Fatal(got, err)
	}
	for _, changed := range [][]byte{nil, append(append([]byte(nil), raw...), []byte("# changed\n")...), []byte(strings.Replace(string(raw), "candidate-helper", "administrator-helper", 1)), []byte(strings.Replace(string(raw), digest, strings.ToUpper(digest), 1))} {
		if _, err := nativeAdmissionExecutionDigest(changed); err == nil {
			t.Fatal("noncanonical gate admitted")
		}
	}
}
