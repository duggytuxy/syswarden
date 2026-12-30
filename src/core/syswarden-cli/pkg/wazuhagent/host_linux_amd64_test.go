//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	debianOS = "ID=debian\nVERSION_ID=\"13\"\n"
	dpkgRow  = "dpkg\tamd64\tinstall ok installed\t1.22.1\n"
	rpmRow   = "rpm\tx86_64\t0\t4.19.1-1\n"
	debAgent = "wazuh-agent\tamd64\tinstall ok installed\t5.0.0-1\n"
	rpmAgent = "wazuh-agent\tx86_64\t0\t5.0.0-1\n"
)

func fixtureConfigIdentity(file unix.Stat_t) configIdentity {
	return configIdentityOf(unix.Stat_t{Mode: unix.S_IFDIR | 0755}, unix.Stat_t{Mode: unix.S_IFDIR | 0770}, file)
}

func fixtureConfigFile() unix.Stat_t {
	return unix.Stat_t{Mode: unix.S_IFREG | 0640, Size: 128, Nlink: 1}
}

func fixtureQueryIdentity() fileIdentity {
	return identityOf(unix.Stat_t{Mode: unix.S_IFREG | 0755, Size: 1})
}

func fakeHostProbe(t *testing.T, inventory string, tree bool) hostProbe {
	t.Helper()
	return hostProbe{
		emptyUpdates: func(path string, _ fileIdentity) bool { return path == debUpdates },
		lstat: func(path string, st *unix.Stat_t) error {
			st.Mode = unix.S_IFDIR | 0755
			switch path {
			case "/usr/bin/dpkg-query", "/usr/bin/rpm":
				st.Mode, st.Size = unix.S_IFREG|0755, 1
			case "/var/lib/dpkg/status", "/usr/lib/sysimage/rpm/rpmdb.sqlite":
				st.Mode, st.Size = unix.S_IFREG|0644, 1
			case rpmDatabase + "-wal", rpmDatabase + "-journal", rpmDatabase + "-shm":
				return unix.ENOENT
			case "/var/ossec":
				if !tree {
					return unix.ENOENT
				}
			}
			return nil
		},
		configStat: func(root string) (configIdentity, error) {
			if !tree || root != "/var/ossec" {
				t.Fatal("unexpected configuration lookup")
			}
			return fixtureConfigIdentity(fixtureConfigFile()), nil
		},
		run: func(cmd *exec.Cmd) error {
			expected := []string{"/usr/bin/dpkg-query", "--no-pager", "--show",
				"--showformat=${Package}\t${Architecture}\t${Status}\t${Version}\n"}
			if strings.Contains(inventory, rpmRow) {
				expected = []string{"/usr/bin/rpm", "--noplugins", "--dbpath", "/usr/lib/sysimage/rpm",
					"--query", "--all", "--queryformat", "%{NAME}\t%{ARCH}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\n"}
			}
			env := []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C", "LANG=C", "PATH=/usr/bin"}
			if cmd.Path != expected[0] || !slices.Equal(cmd.Args, expected) || !slices.Equal(cmd.Env, env) ||
				cmd.Dir != "/" || cmd.Stdin != nil || cmd.Cancel == nil || cmd.WaitDelay != time.Second {
				t.Fatal("unexpected package inventory command or child environment")
			}
			_, err := io.WriteString(cmd.Stdout, inventory)
			return err
		},
	}
}

func TestInspectSupportedHosts(t *testing.T) {
	for _, tc := range []struct {
		os, inventory string
		want          Host
	}{
		{debianOS, dpkgRow, Host{Family: "deb", Platform: "debian-13"}},
		{"ID='ubuntu'\nVERSION_ID=24.04", dpkgRow + debAgent, Host{Family: "deb", Platform: "ubuntu-24.04", Version: "5.0.0-1", ConfigPresent: true}},
		{"ID=almalinux\nVERSION_ID=10.1", rpmRow + rpmAgent, Host{Family: "rpm", Platform: "almalinux-10", Version: "5.0.0-1", ConfigPresent: true}},
		{"ID=\"rhel\"\nVERSION_ID=10", rpmRow, Host{Family: "rpm", Platform: "rhel-10"}},
		{debianOS, dpkgRow + "other\tall\tinstall ok installed\t\xc3\xa9\n" + strings.Replace(debAgent, "5.0.0-1", "4.14.2-2", 1),
			Host{Family: "deb", Platform: "debian-13", Version: "4.14.2-2", ConfigPresent: true}},
	} {
		tc.want.query = fixtureQueryIdentity()
		if tc.want.ConfigPresent {
			tc.want.config = fixtureConfigIdentity(fixtureConfigFile())
		}
		got, err := fakeHostProbe(t, tc.inventory, tc.want.ConfigPresent).inspect(t.Context(), tc.os)
		if err != nil || got != tc.want {
			t.Errorf("host = %+v, %v, want %+v", got, err, tc.want)
		}
	}
}

func TestUnsupportedHostNeverQueriesPackages(t *testing.T) {
	for _, raw := range []string{
		"ID=alpine\nVERSION_ID=3.23", "ID=debian\nVERSION_ID=12", "ID=ubuntu\nVERSION_ID=24.04.1",
		"ID=rhel\nVERSION_ID=10beta", "ID=rocky\nVERSION_ID=10\nID_LIKE=rhel", "ID=almalinux\nVERSION_ID=9.6",
		"ID=debian", debianOS + "ID=debian", debianOS + "VERSION_ID=13", debianOS + " ID=alpine",
		debianOS + "\x00", debianOS + "#" + strings.Repeat("x", releaseLimit),
	} {
		if _, err := (hostProbe{}).inspect(t.Context(), raw); err == nil {
			t.Error("accepted unsupported or ambiguous release")
		}
	}
}

func TestInventoryRejectsAmbiguousRegistrations(t *testing.T) {
	for _, raw := range []string{
		"", debAgent, dpkgRow + dpkgRow, dpkgRow + debAgent + debAgent, dpkgRow + "garbage\n",
		dpkgRow + " " + debAgent, dpkgRow + strings.Replace(debAgent, "agent", "agent:i386", 1),
		dpkgRow + strings.TrimSuffix(debAgent, "\n"), dpkgRow + strings.Replace(debAgent, "amd64", "i386", 1),
		dpkgRow + strings.Replace(debAgent, "5.0.0-1", "01:5.0.0-1", 1), dpkgRow + strings.Replace(debAgent, "-1", "-rc1", 1),
		dpkgRow + strings.Replace(debAgent, "agent", "manager", 1), dpkgRow + debAgent + "wazuh-manager\tamd64\tinstall ok installed\t5.0.0-1\n",
	} {
		if _, err := inventoryVersion("deb", raw); err == nil {
			t.Errorf("accepted ambiguous Debian inventory %q", raw)
		}
	}
	for _, state := range []string{"deinstall ok config-files", "install ok half-configured", "install ok unpacked",
		"install reinstreq installed", "install ok triggers-pending", "deinstall ok installed", "purge ok not-installed"} {
		if _, err := inventoryVersion("deb", dpkgRow+strings.Replace(debAgent, "install ok installed", state, 1)); err == nil {
			t.Errorf("accepted agent state %q", state)
		}
	}
	for _, agent := range []string{rpmAgent + rpmAgent, strings.Replace(rpmAgent, "x86_64", "noarch", 1),
		strings.Replace(rpmAgent, "\t0\t", "\t1\t", 1), strings.Replace(rpmAgent, "-1", "", 1), strings.Replace(rpmAgent, "agent", "manager", 1)} {
		if _, err := inventoryVersion("rpm", rpmRow+agent); err == nil {
			t.Errorf("accepted ambiguous RPM inventory %q", agent)
		}
	}
}

func TestFirstInstallDistinguishesExistingRegistrations(t *testing.T) {
	held := strings.Replace(debAgent, "install ok installed", "hold ok installed", 1)
	for _, invalid := range []string{held, dpkgRow + held + debAgent, dpkgRow + held + "malformed\n"} {
		if version, err := inventoryVersion("deb", invalid); err == nil || version != "" || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatal("package hold hid an ambiguous registration", err)
		}
	}
	for _, family := range []string{"deb", "rpm"} {
		for _, tc := range []struct{ version, reason string }{
			{"4.14.2-1", "pre-5"},
			{"5.0.0-2", "revision differs"},
			{"5.1.0-1", "revision differs"},
			{"15.0.0-1", "outside the supported"},
			{"5.0.0-private", "ambiguous native package inventory"},
			{"held", "package hold"},
		} {
			if tc.version == "held" && family != "deb" {
				continue
			}
			t.Run(family+"/"+tc.version, func(t *testing.T) {
				f := newFirstInstall(t, family)
				inventory, release := dpkgRow+debAgent, debianOS
				if family == "rpm" {
					inventory, release = rpmRow+rpmAgent, "ID=rhel\nVERSION_ID=10\n"
				}
				if tc.version == "held" {
					inventory = dpkgRow + held
				} else {
					inventory = strings.Replace(inventory, nativeVersion, tc.version, 1)
				}
				probe := fakeHostProbe(t, inventory, true)
				f.engine.inspect = func(ctx context.Context) (Host, error) { return probe.inspect(ctx, release) }
				f.engine.stage = func() (*os.File, error) {
					t.Fatal("existing registration reached archive staging")
					return nil, nil
				}
				for _, token := range []string{"", f.token} {
					text, err := f.attempt(t.Context(), token)
					if err == nil || !strings.Contains(err.Error(), tc.reason) || strings.Contains(err.Error(), tc.version) ||
						text != "" || f.file != nil || len(f.calls) != 0 {
						t.Fatal("registration misclassified, exposed or changed", err)
					}
					f.assertFiles()
				}
			})
		}
	}
}

func TestProbeRejectsQueryFailures(t *testing.T) {
	for _, run := range []func(*exec.Cmd) error{
		func(*exec.Cmd) error { return errors.New("private diagnostic") },
		func(cmd *exec.Cmd) error {
			_, _ = io.WriteString(cmd.Stdout, dpkgRow)
			_, _ = io.WriteString(cmd.Stderr, "private diagnostic")
			return nil
		},
		func(cmd *exec.Cmd) error {
			_, _ = io.WriteString(cmd.Stdout, dpkgRow)
			_, _ = cmd.Stdout.Write(make([]byte, 4<<20))
			return nil
		},
	} {
		p := fakeHostProbe(t, dpkgRow, false)
		p.run = run
		if host, err := p.inspect(t.Context(), debianOS); err == nil || strings.Contains(err.Error(), "private") || host != (Host{}) {
			t.Errorf("query failure returned %+v, %v", host, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (hostProbe{}).inspect(ctx, debianOS); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled inspection returned %v", err)
	}
}

func TestWazuhInventoryRequiresStableInputs(t *testing.T) {
	for _, sample := range []struct{ family, release, inventory, tool, database string }{
		{"deb", debianOS, dpkgRow, "/usr/bin/dpkg-query", "/var/lib/dpkg/status"},
		{"rpm", "ID=almalinux\nVERSION_ID=10", rpmRow, "/usr/bin/rpm", "/usr/lib/sysimage/rpm/rpmdb.sqlite"},
	} {
		for _, change := range []string{"database replacement", "database edit", "tool replacement", "untrusted parent", "read only"} {
			t.Run(sample.family+"/"+change, func(t *testing.T) {
				f := newFirstInstall(t, sample.family)
				p := fakeHostProbe(t, sample.inventory, false)
				stat, run := p.lstat, p.run
				calls := 0
				p.run = func(cmd *exec.Cmd) error {
					calls++
					return run(cmd)
				}
				p.lstat = func(path string, st *unix.Stat_t) error {
					err := stat(path, st)
					if calls == 1 {
						switch path {
						case sample.database:
							switch change {
							case "database replacement":
								st.Ino++
							case "database edit":
								st.Ctim.Nsec++
							case "read only":
								st.Atim.Nsec++
							}
						case sample.tool:
							if change == "tool replacement" {
								st.Ino++
							}
						case "/usr/bin":
							if change == "untrusted parent" {
								st.Mode |= 0020
							}
						}
					}
					return err
				}
				f.engine.inspect = func(ctx context.Context) (Host, error) { return p.inspect(ctx, sample.release) }
				text, err := f.attempt(t.Context(), "")
				if change == "read only" {
					if err != nil || !strings.Contains(text, f.token) || calls != 2 {
						t.Fatal("ordinary inventory read prevented review")
					}
				} else if err == nil || text != "" || calls != 1 || f.file != nil {
					t.Fatal("inventory changes reached package review")
				}
				f.assertFiles()
			})
		}
	}

	for _, action := range []string{"list-units", "show"} {
		t.Run(action, func(t *testing.T) {
			p := managerFixture(t, func() string { return managerReady })
			stat := p.lstat
			queried := false
			p.lstat = func(path string, st *unix.Stat_t) error {
				err := stat(path, st)
				if queried && path == "/usr/bin/systemctl" {
					st.Ino++
				}
				return err
			}
			p.run = func(cmd *exec.Cmd) error {
				queried = true
				output := managerReady
				if action == "show" {
					output = "Id=wazuh-agent.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"
				}
				_, err := io.WriteString(cmd.Stdout, output)
				return err
			}
			if raw, ok := p.unitQuery(t.Context(), action); !queried || ok || raw != "" {
				t.Fatal("accepted a response after manager tool replacement")
			}
		})
	}
}

func TestProbeRejectsUnsafeMetadataAndResidue(t *testing.T) {
	for _, tc := range []struct {
		path string
		st   unix.Stat_t
	}{
		{"/usr/bin", unix.Stat_t{Mode: unix.S_IFDIR | 0775}},
		{"/usr/bin/dpkg-query", unix.Stat_t{Mode: unix.S_IFLNK | 0777}},
		{"/usr/bin/dpkg-query", unix.Stat_t{Mode: unix.S_IFREG | 0644, Size: 1}},
		{"/usr/bin/dpkg-query", unix.Stat_t{Mode: unix.S_IFREG | 0755, Size: 1, Uid: 1}},
		{"/var/lib/dpkg/status", unix.Stat_t{Mode: unix.S_IFREG | 0644}},
	} {
		p := fakeHostProbe(t, dpkgRow, false)
		stat := p.lstat
		p.lstat = func(path string, st *unix.Stat_t) error {
			if path == tc.path {
				*st = tc.st
				return nil
			}
			return stat(path, st)
		}
		p.run = func(*exec.Cmd) error {
			t.Fatal("executed untrusted query")
			return nil
		}
		if _, err := p.inspect(t.Context(), debianOS); err == nil {
			t.Errorf("accepted unsafe %s", tc.path)
		}
	}
	if _, err := fakeHostProbe(t, dpkgRow, true).inspect(t.Context(), debianOS); err == nil {
		t.Fatal("accepted residual Wazuh tree as absent")
	}
	if _, err := fakeHostProbe(t, dpkgRow+debAgent, false).inspect(t.Context(), debianOS); err == nil {
		t.Fatal("accepted installed agent without its tree")
	}
	for _, statErr := range []error{unix.EACCES, unix.ENOENT, unix.ELOOP} {
		p := fakeHostProbe(t, dpkgRow+debAgent, true)
		p.configStat = func(string) (configIdentity, error) { return configIdentity{}, statErr }
		if _, err := p.inspect(t.Context(), debianOS); err == nil {
			t.Errorf("accepted unavailable configuration after %v", statErr)
		}
	}
	for _, st := range []unix.Stat_t{
		{Mode: unix.S_IFREG, Size: 1, Nlink: 1},
		{Mode: unix.S_IFREG | 0640, Size: 1, Nlink: 1, Uid: 1},
		{Mode: unix.S_IFREG | 0660, Size: 1, Nlink: 1},
		{Mode: unix.S_IFREG | 0640, Size: 1, Nlink: 2},
		{Mode: unix.S_IFREG | 0640, Nlink: 1},
		{Mode: unix.S_IFLNK | 0640, Size: 1, Nlink: 1},
	} {
		p := fakeHostProbe(t, dpkgRow+debAgent, true)
		p.configStat = func(string) (configIdentity, error) {
			return fixtureConfigIdentity(st), nil
		}
		if _, err := p.inspect(t.Context(), debianOS); err == nil {
			t.Errorf("accepted unsafe configuration %+v", st)
		}
	}
}

func TestRegistrationRequiresStableConfigurationMetadata(t *testing.T) {
	for name, change := range map[string]func(*unix.Stat_t){
		"device":      func(st *unix.Stat_t) { st.Dev++ },
		"replacement": func(st *unix.Stat_t) { st.Ino++ },
		"mode":        func(st *unix.Stat_t) { st.Mode = unix.S_IFREG | 0600 },
		"group":       func(st *unix.Stat_t) { st.Gid++ },
		"size":        func(st *unix.Stat_t) { st.Size++ },
		"change":      func(st *unix.Stat_t) { st.Ctim.Nsec++ },
		"edit":        func(st *unix.Stat_t) { st.Mtim.Nsec++ },
		"read only":   func(st *unix.Stat_t) { st.Atim.Nsec++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			p := fakeHostProbe(t, dpkgRow+debAgent, true)
			calls := 0
			p.configStat = func(string) (configIdentity, error) {
				st := fixtureConfigFile()
				calls++
				if calls > 1 {
					change(&st)
				}
				return fixtureConfigIdentity(st), nil
			}
			f.engine.inspect = func(ctx context.Context) (Host, error) { return p.inspect(ctx, debianOS) }
			text, err := f.attempt(t.Context(), "")
			if calls != 2 || len(f.calls) != 0 {
				t.Fatal("wrong number of observations or package action")
			}
			if name == "read only" {
				if err != nil || text == "" {
					t.Fatal("read changed identity", err)
				}
			} else if !errors.Is(err, errStale) || text != "" {
				t.Fatal("accepted changed configuration", err)
			}
			f.assertFiles()
		})
	}
}

func TestAgentOutcomeKeepsFileMetadataPrivate(t *testing.T) {
	f := newFirstInstall(t, "rpm")
	before := f.host
	before.Version, before.ConfigPresent = nativeVersion, true
	want, err := outcome(f.token, before)
	if err != nil {
		t.Fatal(err)
	}
	before.query.inode++
	before.config = configIdentity{
		fileIdentity: fileIdentity{device: 10, inode: 20, size: 30},
		tree:         directoryIdentity{device: 11, inode: 21},
		etc:          directoryIdentity{device: 12, inode: 22},
	}
	got, err := outcome(f.token, before)
	if err != nil || string(got) != string(want) {
		t.Fatal("file identity changed the v1 outcome")
	}
	inspect := f.engine.inspect
	var observations uint64
	f.engine.inspect = func(ctx context.Context) (Host, error) {
		h, err := inspect(ctx)
		if h.ConfigPresent {
			observations++
			h.config.inode = observations
		}
		return h, err
	}
	text, err := f.attempt(t.Context(), f.token)
	if !errors.Is(err, errPending) || strings.Contains(text, " installed.") || observations != 2 || !slices.Equal(f.calls, []string{"check", "apply"}) {
		t.Fatal("changed configuration reported as stable or native action retried", err, observations, f.calls)
	}
	f.assertFiles(intentName, outcomeName)
}

func TestWazuhRPMQueryRequiresStableJournals(t *testing.T) {
	for _, suffix := range []string{"-journal", "-wal"} {
		checkWazuhRPMSidecar(t, suffix)
	}
}

func TestWazuhRPMQueryRequiresTrustedSharedMemory(t *testing.T) {
	checkWazuhRPMSidecar(t, "-shm")
}

func checkWazuhRPMSidecar(t *testing.T, suffix string) {
	t.Helper()
	for _, change := range []string{"appeared", "removed", "edit", "replaced", "linked", "unreadable", "symbolic link", "owner", "permissions", "read only"} {
		t.Run(suffix+"/"+change, func(t *testing.T) {
			p := fakeHostProbe(t, rpmRow, false)
			stat, run := p.lstat, p.run
			queried := false
			p.run = func(cmd *exec.Cmd) error {
				queried = true
				return run(cmd)
			}
			p.lstat = func(path string, st *unix.Stat_t) error {
				if path != rpmDatabase+suffix {
					return stat(path, st)
				}
				*st = unix.Stat_t{Mode: unix.S_IFREG | 0600, Nlink: 1}
				if change == "linked" {
					st.Nlink++
				}
				if change == "unreadable" {
					return unix.EACCES
				}
				if !queried && change == "appeared" || queried && change == "removed" {
					return unix.ENOENT
				}
				if queried {
					switch change {
					case "symbolic link":
						st.Mode = unix.S_IFLNK | 0777
					case "owner":
						st.Uid++
					case "permissions":
						st.Mode |= 0020
					case "edit":
						st.Size++
					case "replaced":
						st.Ino++
					case "read only":
						st.Atim.Nsec++
					}
				}
				return nil
			}
			h, err := p.inspect(t.Context(), "ID=rhel\nVERSION_ID=10")
			if change == "read only" {
				if err != nil || !queried || h.Family != "rpm" {
					t.Fatal("reading an empty sidecar prevented inspection")
				}
				return
			}
			wantQuery := change != "linked" && change != "unreadable"
			if queried != wantQuery || err == nil || h != (Host{}) || strings.Contains(err.Error(), rpmDatabase) {
				t.Fatal("untrusted sidecar used or exposed during inspection")
			}
		})
	}
}

func TestWazuhDebianRequiresEmptyUpdates(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "updates")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	sample := func(name string) fileIdentity {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Lstat(name, &st); err != nil {
			t.Fatal(err)
		}
		return identityOf(st)
	}
	old := sample(path)
	if !emptyUpdateDirectory(path, old) {
		t.Fatal("empty directory rejected")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if emptyUpdateDirectory(link, old) {
		t.Fatal("followed a directory link")
	}
	if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if emptyUpdateDirectory(path, old) {
		t.Fatal("replacement directory accepted")
	}
	if err := os.Symlink("missing", filepath.Join(path, "0000")); err != nil {
		t.Fatal(err)
	}
	if emptyUpdateDirectory(path, sample(path)) {
		t.Fatal("pending update entry ignored")
	}
	for _, change := range []string{"before", "after", "directory changed"} {
		t.Run(change, func(t *testing.T) {
			p := fakeHostProbe(t, dpkgRow, false)
			stat, run := p.lstat, p.run
			queried, checked := false, false
			p.run = func(cmd *exec.Cmd) error {
				queried = true
				return run(cmd)
			}
			p.emptyUpdates = func(path string, _ fileIdentity) bool {
				checked = true
				return path == debUpdates && change != "before" && !queried
			}
			p.lstat = func(path string, st *unix.Stat_t) error {
				err := stat(path, st)
				if checked && change == "directory changed" && path == debUpdates {
					st.Ino++
				}
				return err
			}
			h, err := p.inspect(t.Context(), debianOS)
			if !checked || queried != (change == "after") || err == nil || h != (Host{}) || strings.Contains(err.Error(), debUpdates) {
				t.Fatal("pending or uncertain update directory allowed inventory or leaked its path")
			}
		})
	}
}

func TestWazuhReleaseIdentityAcrossInventory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "release")
	if err := os.WriteFile(path, []byte(debianOS), 0600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	pinned := releaseIdentity{path: path, target: identityOf(st)}
	if data, ok := readOSRelease(pinned); !ok || data != debianOS {
		t.Fatal("stable OS release could not be read")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if _, ok := readOSRelease(pinned); ok {
		t.Fatal("followed a replacement link")
	}
	for _, sample := range []struct{ inventory, release string }{{dpkgRow, debianOS}, {rpmRow, "ID=rhel\nVERSION_ID=10\n"}} {
		for _, change := range []string{"stable", "before query", "during query", "during approval", "shared", "oversize"} {
			t.Run(sample.inventory[:3]+"/"+change, func(t *testing.T) {
				p := fakeHostProbe(t, sample.inventory, false)
				stat, run := p.lstat, p.run
				changed, queried := false, false
				p.lstat = func(path string, st *unix.Stat_t) error {
					if path != "/etc/os-release" {
						return stat(path, st)
					}
					st.Mode, st.Size = unix.S_IFREG|0644, int64(len(sample.release))
					if changed {
						st.Ino++
					}
					switch change {
					case "shared":
						st.Mode |= 0020
					case "oversize":
						st.Size = releaseLimit + 1
					}
					return nil
				}
				p.run = func(cmd *exec.Cmd) error {
					queried = true
					changed = change == "during query"
					return run(cmd)
				}
				before, ok := p.releaseIdentity()
				h, err := p.inspectRelease(t.Context(), func(source releaseIdentity) (string, bool) {
					changed = change == "before query"
					return sample.release, ok && source == before
				})
				if change == "stable" || change == "during approval" {
					if err != nil || !queried || h.Family == "" || h.release != before || !before.current(p) {
						t.Fatal("stable OS identity refused")
					}
					changed = change == "during approval"
					if before.current(p) == changed {
						t.Fatal("incorrect OS identity at dispatch")
					}
					return
				}
				if err == nil || h != (Host{}) || queried != (change == "during query") || strings.Contains(err.Error(), "/etc/") {
					t.Fatal("unsafe or changed release exposed a host or ran a query")
				}
			})
		}
	}
}

func TestWazuhInventoryCoversAgentTreeInspection(t *testing.T) {
	for _, sample := range []struct{ family, release, inventory, agent, tool, database string }{
		{"deb", debianOS, dpkgRow, debAgent, debQuery, debDatabase},
		{"rpm", "ID=rhel\nVERSION_ID=10\n", rpmRow, rpmAgent, rpmQuery, rpmDatabase},
	} {
		for _, state := range []string{"absent", "installed"} {
			for _, change := range []string{"query tool", "database", "read only"} {
				t.Run(sample.family+"/"+state+"/"+change, func(t *testing.T) {
					installed := state == "installed"
					rows := sample.inventory
					if installed {
						rows += sample.agent
					}
					p := fakeHostProbe(t, rows, installed)
					stat, config := p.lstat, p.configStat
					checked := false
					p.lstat = func(path string, st *unix.Stat_t) error {
						err := stat(path, st)
						if !installed && path == "/var/ossec" {
							checked = true
						}
						if checked {
							switch path {
							case sample.tool:
								st.Atim.Nsec++
								if change == "query tool" {
									st.Ino++
								}
							case sample.database:
								st.Atim.Nsec++
								if change == "database" {
									st.Mtim.Nsec++
								}
							}
						}
						return err
					}
					p.configStat = func(path string) (configIdentity, error) {
						checked = true
						return config(path)
					}
					before, ok := p.dispatchInventory(sample.family)
					if !ok {
						t.Fatal("initial inventory refused")
					}
					got, err := p.inspect(t.Context(), sample.release)
					stable := change == "read only"
					if !checked || before.current(p) != stable {
						t.Fatal("dispatch and inspection disagree about package inventory")
					}
					if stable {
						if err != nil || got.ConfigPresent != installed || got.Family != sample.family {
							t.Fatal("ordinary reads prevented inspection")
						}
					} else if err == nil || got != (Host{}) || strings.Contains(err.Error(), sample.tool) || strings.Contains(err.Error(), sample.database) {
						t.Fatal("changed inventory returned a host or exposed private paths")
					}
				})
			}
		}
	}
}

func TestWazuhReleaseContinuityAcrossInstallation(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, change := range []string{"stable", "package test", "authorization", "postflight", "service", "existing"} {
			t.Run(family+"/"+change, func(t *testing.T) {
				f := newFirstInstall(t, family)
				f.host.release = releaseIdentity{path: "private-selector", selector: fileIdentity{inode: 7}, target: fileIdentity{inode: 8}}
				token := f.token
				switch change {
				case "package test":
					f.preflight = func() error { f.host.release.selector.inode++; return nil }
				case "authorization":
					run := f.engine.run
					f.engine.run = func(ctx context.Context, plan review, file *os.File, dryRun bool, confirm func() error) error {
						if !dryRun {
							f.host.release.target.inode++
						}
						return run(ctx, plan, file, dryRun, confirm)
					}
				case "postflight":
					f.apply = func() error {
						f.host.Version, f.host.ConfigPresent = nativeVersion, true
						f.host.release.target.modified.Sec++
						return nil
					}
				case "existing", "service":
					if change == "existing" {
						f.host.Version, f.host.ConfigPresent, token = nativeVersion, true, ""
					}
					f.engine.service = func(context.Context) string {
						f.host.release.selector.inode++
						return "active/running"
					}
				}
				out, err := f.attempt(t.Context(), token)
				if strings.Contains(out, "private-selector") || strings.Contains(out, "active/running") {
					t.Fatal("private release identity or stale service observation disclosed")
				}
				switch change {
				case "stable":
					f.assertFiles(intentName, outcomeName)
					raw, readErr := fixtureRoot(t, f.dir).ReadFile(outcomeName)
					if err != nil || readErr != nil || strings.Contains(string(raw), "private-selector") {
						t.Fatal("stable installation refused or release identity persisted")
					}
				case "existing", "package test":
					f.assertFiles()
					if !errors.Is(err, errStale) || slices.Contains(f.calls, "apply") {
						t.Fatal("changed release allowed confirmation or dispatch")
					}
				case "authorization", "postflight":
					f.assertFiles(intentName)
					if !errors.Is(err, errPending) || slices.Contains(f.calls, "apply") != (change == "postflight") {
						t.Fatal("incorrect dispatch or recovery after release change")
					}
				case "service":
					f.assertFiles(intentName, outcomeName)
					if !errors.Is(err, errPending) {
						t.Fatal("reported success after a late release change")
					}
				}
			})
		}
	}
}

func TestWazuhQueryIdentityAcrossInstallation(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, phase := range []string{"stable", "preview", "package test", "authorization", "postflight", "service", "existing"} {
			t.Run(family+"/"+phase, func(t *testing.T) {
				f := newFirstInstall(t, family)
				tool, release, inventory := debQuery, debianOS, dpkgRow
				if family == "rpm" {
					tool, release, inventory = rpmQuery, "ID=almalinux\nVERSION_ID=10", rpmRow
				}
				probe := fakeHostProbe(t, inventory, false)
				stat := probe.lstat
				replaced := false
				probe.lstat = func(path string, st *unix.Stat_t) error {
					err := stat(path, st)
					switch path {
					case "/etc/os-release":
						st.Mode, st.Size = unix.S_IFREG|0644, int64(len(release))
					case tool:
						if replaced {
							st.Ino++
						}
					}
					return err
				}
				f.engine.currentInputs = probe.currentInputs
				f.engine.inspect = func(ctx context.Context) (Host, error) {
					if !f.host.ConfigPresent {
						return probe.inspectRelease(ctx, func(releaseIdentity) (string, bool) { return release, true })
					}
					h := f.host
					var ok bool
					h.release, ok = probe.releaseIdentity()
					if !ok {
						t.Fatal("invalid release fixture")
					}
					h.query, ok = probe.trustedIdentity(tool, unix.S_IFREG)
					if !ok {
						t.Fatal("invalid tool fixture")
					}
					return h, nil
				}
				token := f.token
				switch phase {
				case "preview":
					token = ""
					copyArchive := f.engine.copy
					f.engine.copy = func(dir *os.File, a artifact, uid uint32) (*os.File, error) {
						replaced = true
						return copyArchive(dir, a, uid)
					}
				case "package test":
					f.preflight = func() error { replaced = true; return nil }
				case "authorization":
					run := f.engine.run
					f.engine.run = func(ctx context.Context, plan review, file *os.File, dryRun bool, confirm func() error) error {
						replaced = !dryRun
						return run(ctx, plan, file, dryRun, confirm)
					}
				case "postflight":
					f.apply = func() error {
						f.host.Version, f.host.ConfigPresent, replaced = nativeVersion, true, true
						return nil
					}
				case "service", "existing":
					if phase == "existing" {
						f.host.Version, f.host.ConfigPresent, token = nativeVersion, true, ""
					}
					f.engine.service = func(context.Context) string {
						replaced = true
						return "active/running"
					}
				}
				out, err := f.attempt(t.Context(), token)
				if strings.Contains(out, tool) || strings.Contains(out, "active/running") ||
					strings.Contains(out, "--approve-plan") || (phase != "stable" && strings.Contains(out, " installed.")) {
					t.Fatal("disclosed query path or confirmed a changed installation")
				}
				switch phase {
				case "stable":
					f.assertFiles(intentName, outcomeName)
					if err != nil {
						t.Fatal(err)
					}
				case "preview", "package test", "existing":
					f.assertFiles()
					if !errors.Is(err, errStale) || slices.Contains(f.calls, "apply") {
						t.Fatal("changed tool allowed confirmation or dispatch", err)
					}
				case "authorization", "postflight":
					f.assertFiles(intentName)
					if !errors.Is(err, errPending) || slices.Contains(f.calls, "apply") != (phase == "postflight") {
						t.Fatal("incorrect dispatch or recovery", err)
					}
				case "service":
					f.assertFiles(intentName, outcomeName)
					if !errors.Is(err, errPending) {
						t.Fatal("reported success after a late tool change", err)
					}
				}
			})
		}
	}
}
