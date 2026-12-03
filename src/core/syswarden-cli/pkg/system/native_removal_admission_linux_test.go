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

func TestNativeRemovalEnrollmentLeavesNoJournalUntilCompletionIsSettled(t *testing.T) {
	for _, action := range []string{"--remove", "--purge"} {
		t.Run(action, func(t *testing.T) {
			active := filepath.Join(t.TempDir(), "native-removal")
			pending := true
			var leases, publications int
			incomplete := errors.New("original completion is pending")
			inventory := func(context.Context, string, ...string) ([]byte, error) {
				return []byte("syswarden-base\tinstall ok installed\t5.00.0\tamd64\n"), nil
			}
			enroll := func(target string) error {
				selected := false
				err := nativeRemovalAdmissionWith(t.Context(), []string{"dpkg", action, target}, inventory, func() error {
					selected = true
					return nil
				})
				if err != nil || !selected {
					return err
				}
				var events []string
				lease := &sshRemovalLeaseFixture{events: &events}
				acquire := func() (sshRemovalLifecycle, error) { leases++; return lease, nil }
				check := func() error {
					if pending {
						return incomplete
					}
					return nil
				}
				publish := func() error {
					if lease.closed || lease.checks == 0 || pending {
						t.Fatal("publication escaped the reviewed lifecycle")
					}
					publications++
					return os.Mkdir(active, 0700)
				}
				return beginRemovalWithSSHLifecycle(acquire, check, func() error { return nil }, publish)
			}
			if err := enroll("unrelated"); err != nil || leases != 0 {
				t.Fatal("unrelated package consulted product state", err)
			}
			if err := enroll("syswarden-base"); !errors.Is(err, incomplete) || publications != 0 {
				t.Fatal("pending effect did not stop enrollment", err)
			}
			if err := requireUnoccupiedDEBRemovalEnrollment(active); err != nil {
				t.Fatal("refusal left an enrollment", err)
			}
			pending = false
			if err := enroll("syswarden-base"); err != nil || publications != 1 || leases != 2 {
				t.Fatal("settled effect did not permit exactly one new enrollment", err)
			}
			if err := requireUnoccupiedDEBRemovalEnrollment(active); err == nil {
				t.Fatal("a new completion could start between enrollment and prerm")
			}
		})
	}
}

func TestNativeRemovalKeepsPreexistingUnsealedOrForeignEnrollment(t *testing.T) {
	for _, kind := range []string{"unsealed", "dangling-symlink", "unavailable-parent"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			active := filepath.Join(parent, "native-removal")
			switch kind {
			case "unsealed":
				if err := os.Mkdir(active, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(active, "intent.json"), []byte("original preserved evidence"), 0600); err != nil {
					t.Fatal(err)
				}
			case "dangling-symlink":
				if err := os.Symlink("missing", active); err != nil {
					t.Fatal(err)
				}
			case "unavailable-parent":
				if err := os.WriteFile(active, nil, 0600); err != nil {
					t.Fatal(err)
				}
				active = filepath.Join(active, "child")
			}
			if err := requireUnoccupiedDEBRemovalEnrollment(active); err == nil {
				t.Fatal("occupied or unavailable enrollment admitted a new effect")
			}
			if kind == "unsealed" {
				root, err := os.OpenRoot(active)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = root.Close() })
				data, err := root.ReadFile("intent.json")
				if err != nil || string(data) != "original preserved evidence" {
					t.Fatal("existing unsealed enrollment was modified", err)
				}
			}
		})
	}
}

func TestNativeDEBRegistrationSeparatesSelectionFromInstalledState(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, selection := range []string{"install", "deinstall", "purge", "hold"} {
			value, err := parseNativeDEBRegistration([]byte(name+"\t"+selection+" ok installed\t5.00.0\tamd64\n"), name)
			if err != nil || value.Name != name || value.Selection != selection || value.State != "installed" || value.Flag != "ok" {
				t.Fatal(value, err)
			}
		}
	}
	for _, raw := range []string{"", "syswarden\tinstalled\t5.00.0\tamd64\n", "syswarden\tinstall ok installed\t5.00.0\tarm64\n", "syswarden\tinstall ok installed\t5.00.0\tamd64\nextra\n", "syswarden\tinstall ok installed\t5.00.0\tamd64", "syswarden\tinstall  ok installed\t5.00.0\tamd64\n", "foreign\tinstall ok installed\t5.00.0\tamd64\n", "syswarden\tinstall ok installed\t5.00.0\tamd64\r\n", "syswarden\tinstall ok installed\t$(false)\tamd64\n"} {
		if _, err := parseNativeDEBRegistration([]byte(raw), "syswarden"); err == nil {
			t.Fatalf("malformed registration admitted: %q", raw)
		}
	}
}

func TestNativeRemovalAdmissionRefusesBeforeAnyLaterCallback(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, action := range []string{"--remove", "--purge"} {
			for _, kind := range []string{"ready", "active-ssh", "half-configured", "unpacked", "reinstreq", "foreign", "two-identities", "changed-registration", "query-failure"} {
				t.Run(name+"/"+action+"/"+kind, func(t *testing.T) {
					raw := name + "\tinstall ok installed\t5.00.0\tamd64\n"
					switch kind {
					case "half-configured", "unpacked":
						raw = strings.Replace(raw, "ok installed", "ok "+kind, 1)
					case "reinstreq":
						raw = strings.Replace(raw, " ok ", " reinstreq ", 1)
					case "foreign":
						raw = "unrelated\tinstall ok installed\t1.0\tamd64\n"
					case "two-identities":
						other := "syswarden"
						if name == other {
							other = "syswarden-base"
						}
						raw += other + "\tinstall ok installed\t5.00.0\tamd64\n"
					}
					queries, checks := 0, 0
					refusal := errors.New("synthetic managed SSH needs independent restoration")
					read := func(_ context.Context, program string, args ...string) ([]byte, error) {
						queries++
						if program != "/usr/bin/dpkg-query" || len(args) != 2 || args[0] != "--show" || args[1] != nativeDEBRegistrationFormat {
							t.Fatal("query contract changed", program, args)
						}
						if kind == "query-failure" {
							return nil, errors.New("synthetic query failure")
						}
						if kind == "changed-registration" && queries == 2 {
							return []byte(strings.Replace(raw, "install ok", "purge ok", 1)), nil
						}
						return []byte(raw), nil
					}
					check := func() error {
						checks++
						if kind == "active-ssh" {
							return refusal
						}
						return nil
					}
					err := nativeRemovalAdmissionWith(t.Context(), []string{"dpkg", "--status-fd", "7", action, name + ":amd64"}, read, check)
					if (err == nil) != (kind == "ready") {
						t.Fatal("wrong admission", err)
					}
					wantChecks := 0
					if kind == "ready" || kind == "active-ssh" || kind == "changed-registration" {
						wantChecks = 1
					}
					if checks != wantChecks {
						t.Fatal("unhealthy registration reached readiness", checks)
					}
					if kind == "active-ssh" && (!errors.Is(err, refusal) || queries != 1) {
						t.Fatal("refusal did not stop immediately", err, queries)
					}
				})
			}
		}
	}
}

func TestNativeRemovalAdmissionUnrelatedOperationsHaveNoProductObservation(t *testing.T) {
	fail := func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("unrelated operation inspected product state")
		return nil, nil
	}
	check := func() error { t.Fatal("unrelated operation performed readiness check"); return nil }
	for _, args := range [][]string{{"dpkg", "--remove", "unrelated"}, {"dpkg", "--purge", "unrelated"}, {"dpkg", "--install", "candidate.deb"}, {"dpkg", "--configure", "syswarden"}, {"dpkg", "--log", "syswarden", "--remove", "unrelated"}, {"dpkg", "--status-logger", "syswarden-base", "--remove", "unrelated"}} {
		if err := nativeRemovalAdmissionWith(t.Context(), args, fail, check); err != nil {
			t.Fatal(args, err)
		}
	}
}

func TestNativeRemovalAdmissionRejectsAlternateRootsAndAmbiguousSelection(t *testing.T) {
	fail := func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("unsafe operation reached database query")
		return nil, nil
	}
	check := func() error { t.Fatal("unsafe operation reached readiness"); return nil }
	for _, args := range [][]string{{"dpkg", "--root=/alternate", "--remove", "syswarden"}, {"dpkg", "--admindir", "/alternate", "--purge", "syswarden"}, {"dpkg", "--force-script-chrootless", "--remove", "syswarden"}, {"dpkg", "--remove", "syswarden", "syswarden-base"}, {"dpkg", "--remove", "--purge", "syswarden"}, {"dpkg", "--remove", "syswarden", "--log"}} {
		if err := nativeRemovalAdmissionWith(t.Context(), args, fail, check); err == nil {
			t.Fatal(args)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := nativeRemovalAdmissionWith(ctx, []string{"dpkg", "--remove", "syswarden"}, fail, check); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNativeRemovalAdmissionPendingSelectionIsNativeOwned(t *testing.T) {
	for _, selection := range []string{"install", "hold", "deinstall", "purge"} {
		count := 0
		raw := []byte("syswarden-base\t" + selection + " ok installed\t5.00.0\tamd64\n")
		read := func(context.Context, string, ...string) ([]byte, error) { return raw, nil }
		check := func() error { count++; return nil }
		if err := nativeRemovalAdmissionWith(t.Context(), []string{"dpkg", "--remove", "--pending"}, read, check); err != nil {
			t.Fatal(err)
		}
		want := 0
		if selection == "deinstall" || selection == "purge" {
			want = 1
		}
		if count != want {
			t.Fatal(selection, count)
		}
	}
}

func TestNativeRemovalAdmissionPolicyRejectsMetadataBeforeNativeScripts(t *testing.T) {
	for _, kind := range []string{"exact", "private-mode", "executable-mode", "modified", "hardlink", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			name := filepath.Join(root, nativeRemovalAdmissionPath)
			if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.WriteFile(name, []byte(nativeRemovalAdmissionConfiguration), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.Chmod(name, 0644); err != nil { // #nosec G302 -- establish exact private fixture metadata independently of umask
				t.Fatal(err)
			}
			switch kind {
			case "private-mode":
				if err := os.Chmod(name, 0600); err != nil {
					t.Fatal(err)
				}
			case "executable-mode":
				if err := os.Chmod(name, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "modified":
				if err := os.WriteFile(name, []byte("pre-invoke=true\n"), 0644); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(name, name+".operator"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(name, name+".operator"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(name+".operator", name); err != nil {
					t.Fatal(err)
				}
			}
			host, err := os.OpenRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: root, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}, root: host, proofs: map[string]nativeOpenRCProof{}} // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			_, err = readNativeRemovalAdmissionPolicy(reader)
			if (err == nil) != (kind == "exact") {
				t.Fatal(kind, err)
			}
			if _, err := os.Lstat(name); err != nil {
				t.Fatal("policy inspection removed administrator entry", err)
			}
		})
	}
}
