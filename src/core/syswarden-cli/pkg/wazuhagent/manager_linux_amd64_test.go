//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const managerReady = "basic.target loaded active active Basic System\n"

func managerFixture(t *testing.T, inventory func() string) hostProbe {
	t.Helper()
	return hostProbe{
		lstat: func(path string, st *unix.Stat_t) error {
			st.Mode = unix.S_IFDIR | 0755
			switch path {
			case "/usr/bin/systemctl":
				st.Mode, st.Size = unix.S_IFREG|0755, 1
			case "/", "/var", "/usr", "/usr/bin":
				// Only the trusted directory chain exists in this fixture.
			default:
				return unix.ENOENT
			}
			return nil
		},
		run: func(cmd *exec.Cmd) error {
			args := []string{"/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password",
				"--all", "--plain", "--full", "--no-legend", "list-units", "basic.target", "wazuh-agent.service"}
			env := []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C", "LANG=C", "PATH=/usr/bin"}
			if !slices.Equal(cmd.Args, args) || !slices.Equal(cmd.Env, env) || cmd.Path != args[0] || cmd.Dir != "/" ||
				cmd.Stdin != nil || len(cmd.ExtraFiles) != 0 || cmd.Cancel == nil || cmd.WaitDelay != time.Second {
				t.Fatal("unexpected service manager query")
			}
			_, _ = io.WriteString(cmd.Stdout, inventory())
			return nil
		},
	}
}

func TestAgentManagerRequiresPositiveControl(t *testing.T) {
	for _, raw := range []string{
		"", "\n", "basic.target loaded active\n", "other.target loaded active active\n",
		"basic.target loaded inactive dead\n", "basic.target not-found active active\n",
		strings.TrimSuffix(managerReady, "\n"), managerReady + managerReady, managerReady + "\n",
		"basic.target loaded active active\x00\n", "basic.target loaded active active\r\n",
		"basic.target loaded active active " + strings.Repeat("x", 512) + "\n",
		"basic.target loaded active active wazuh-agent.service loaded inactive dead\n",
		"wazuh-agent.service loaded active running\n" + managerReady,
		managerReady + "wazuh-agent.service loaded inactive dead\n",
		managerReady + "wazuh-agent.service masked failed failed\n",
	} {
		p := managerFixture(t, func() string { return raw })
		if !errors.Is(p.checkAgentManager(t.Context()), errAgentServiceState) {
			t.Fatal("missing or ambiguous absence accepted")
		}
	}
	p := managerFixture(t, func() string { return "  " + managerReady })
	if err := p.checkAgentManager(t.Context()); err != nil {
		t.Fatal("clean loaded inventory refused", err)
	}
	t.Run("unsupported query", func(t *testing.T) {
		probe := managerFixture(t, func() string {
			t.Fatal("unsupported query reached the manager")
			return ""
		})
		if raw, ok := probe.unitQuery(t.Context(), "status"); ok || raw != "" {
			t.Fatal("unsupported query accepted")
		}
	})
	for _, cause := range []string{"failed", "cancelled", "diagnostic", "untrusted directory", "untrusted tool"} {
		t.Run(cause, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			q := p
			q.lstat = func(path string, st *unix.Stat_t) error {
				err := p.lstat(path, st)
				if cause == "untrusted directory" && path == "/usr/bin" {
					st.Mode |= 0020
				}
				if cause == "untrusted tool" && path == "/usr/bin/systemctl" {
					st.Uid = 1
				}
				return err
			}
			q.run = func(cmd *exec.Cmd) error {
				switch cause {
				case "failed":
					return errors.New("private reason")
				case "cancelled":
					cancel()
				case "diagnostic":
					_, _ = io.WriteString(cmd.Stderr, "private reason")
				default:
					t.Fatal("untrusted tool ran")
				}
				return p.run(cmd)
			}
			if q.checkAgentManager(ctx) != errAgentServiceState {
				t.Fatal("uncertain manager output was accepted or disclosed")
			}
		})
	}
}

func TestAgentGuardSeparatesQueryDescriptors(t *testing.T) {
	archive, err := os.CreateTemp(t.TempDir(), "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = archive.Close() }()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) }()
	descriptors := []uintptr{archive.Fd(), uintptr(pair[0])}
	for _, fd := range descriptors {
		if _, err := unix.FcntlInt(fd, unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
	}
	if !isolateGuardInputs(descriptors[0], descriptors[1]) {
		t.Fatal("guard inputs were not secured")
	}
	for _, fd := range descriptors {
		if flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("manager query could inherit a guard descriptor")
		}
	}
	if isolateGuardInputs(descriptors[0], ^uintptr(0)) {
		t.Fatal("missing control channel accepted")
	}
}

func TestFirstInstallRefusesLoadedAgentAndRetainsLateIntent(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			const loaded = managerReady + "wazuh-agent.service loaded inactive dead private\n"
			state := loaded
			probe := managerFixture(t, func() string { return state })
			f.engine.pristine = func(ctx context.Context, _ string) error { return probe.checkAgentManager(ctx) }
			if text, err := f.attempt(t.Context(), ""); err != errAgentServiceState || text != "" || len(f.calls) != 0 {
				t.Fatal("loaded unit accepted or disclosed")
			}
			state = managerReady
			if text, err := f.attempt(t.Context(), ""); err != nil || !strings.Contains(text, f.token) {
				t.Fatal("clean preview refused", err)
			}
			run := f.engine.run
			f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
				if check {
					return run(ctx, plan, file, check, confirm)
				}
				stage, err := f.engine.stage()
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = stage.Close() }()
				intent, err := openRecord(stage, intentName)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = intent.file.Close() }()
				dir := t.TempDir()
				ready := func() bool {
					return dispatchInputsCurrent(ctx, probe, dir, os.Geteuid(), stage, intent, f.request, f.engine.stage)
				}
				if !ready() || confirm() != nil {
					t.Fatal("clean handoff refused")
				}
				state = loaded
				if ready() || !dispatchStageCurrent(stage, intent, f.request, f.engine.stage) {
					t.Fatal("manager conflict was not isolated from stage verification")
				}
				return errGuard
			}
			if text, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !errors.Is(err, errGuard) ||
				strings.Contains(text, "private") {
				t.Fatal("late manager conflict lost or disclosed pending recovery")
			}
			f.assertFiles(intentName)
			state = managerReady
			if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("pending request was replayed")
			}
			f.assertFiles(intentName)
		})
	}
}

func TestFirstInstallRefusesLateServiceRestore(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			stage, err := f.engine.stage()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = stage.Close() }()
			intent, err := retain(stage, intentName, f.request)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = intent.file.Close() }()
			dir := t.TempDir()
			probe := managerFixture(t, func() string { return managerReady })
			stat := probe.lstat
			var restored string
			var failure error
			probe.lstat = func(path string, st *unix.Stat_t) error {
				if path == restored {
					st.Mode = unix.S_IFLNK | 0777
					return failure
				}
				return stat(path, st)
			}
			ready := func() bool {
				return dispatchInputsCurrent(t.Context(), probe, dir, os.Geteuid(), stage, intent, f.request, f.engine.stage)
			}
			if !ready() {
				t.Fatal("clean handoff refused")
			}
			for _, name := range []string{
				"/var/ossec", "/etc/init.d/ossec", "/etc/init.d/wazuh-agent", "/etc/rc.d/init.d/wazuh-agent",
				"/etc/default/wazuh-agent", "/etc/sysconfig/wazuh-agent", "/etc/wazuh-manager",
				"/usr/share/doc/wazuh-agent", "/usr/share/lintian/overrides/wazuh-agent",
			} {
				restored = name
				for _, failure = range []error{nil, unix.EACCES} {
					if ready() || !dispatchStageCurrent(stage, intent, f.request, f.engine.stage) {
						t.Fatal("late service restore or uncertain state allowed dispatch or changed intent")
					}
				}
			}
			restored = ""
			if !ready() {
				t.Fatal("fixture did not return to a clean service inventory")
			}
			if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || len(f.calls) != 0 {
				t.Fatal("a later clean inventory authorized replay")
			}
			f.assertFiles(intentName)
		})
	}
}

// No native tool or child process runs. Use a sealed fixture and change
// only metadata returned by the host observer around simulated commands.
func TestFirstInstallBindsTestedNativeManager(t *testing.T) {
	for family, tool := range map[string]string{"deb": "/usr/bin/dpkg", "rpm": "/usr/bin/rpm"} {
		for _, when := range []string{"test", "handoff", "lock", "metadata", "unchanged"} {
			t.Run(family+"/"+when, func(t *testing.T) {
				dir, _, a, uid := stagedInput(t)
				archive, err := snapshot(dir, a, uid)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = archive.Close() }()
				current := unix.Stat_t{Mode: unix.S_IFREG | 0755, Size: 4096, Ino: 7, Nlink: 1}
				probe := hostProbe{lstat: func(path string, st *unix.Stat_t) error {
					if path == tool {
						*st = current
						return nil
					}
					st.Mode = unix.S_IFDIR | 0755
					return nil
				}}
				tests, applied := 0, 0
				probe.run = func(cmd *exec.Cmd) error {
					tests++
					if cmd.Path != tool || (!slices.Contains(cmd.Args, "--no-act") && !slices.Contains(cmd.Args, "--test")) {
						t.Fatal("unexpected package command")
					}
					if when == "test" {
						current.Ino++
					}
					return nil
				}
				manager := nativeManager{probe: probe, dispatch: func(_ context.Context, _ review, _ *os.File, confirm func() error) error {
					if err := confirmNativeLock(confirm, func() bool {
						switch when {
						case "lock":
							current.Ino++
						case "metadata":
							current.Ctim.Nsec++
						case "unchanged":
							current.Atim.Nsec++
						}
						return true
					}); err != nil {
						return err
					}
					applied++
					return nil
				}}
				plan := review{Family: family}
				apply := func() error { return manager.run(t.Context(), plan, archive, false, func() error { return nil }) }
				if err := apply(); !errors.Is(err, errGuard) {
					t.Fatal("missing native test authorized dispatch")
				}
				err = manager.run(t.Context(), plan, archive, true, nil)
				if tests != 1 || (err != nil) != (when == "test") {
					t.Fatal("incorrect native test result", err)
				}
				if when == "handoff" {
					current.Ino++
				}
				if err := apply(); (err == nil) != (when == "unchanged") || (applied == 1) != (when == "unchanged") {
					t.Fatal("manager continuity result differs", err, applied)
				}
				if err := apply(); !errors.Is(err, errGuard) || applied > 1 {
					t.Fatal("consumed native check was replayed")
				}
			})
		}
	}
}

func TestFirstInstallPreservesIndependentAccountChanges(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, change := range []string{"account", "group", "lookup error", "wrong absence", "passwd", "group file"} {
			t.Run(family+"/"+change, func(t *testing.T) {
				dir := t.TempDir()
				files := fixtureRoot(t, dir)
				for _, name := range []string{"passwd", "group"} {
					if err := files.WriteFile(name, []byte("fixture\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				probe := hostProbe{lstat: func(path string, st *unix.Stat_t) error {
					switch path {
					case "/", "/etc":
						*st = unix.Stat_t{Mode: unix.S_IFDIR | 0755}
					case "/etc/passwd", "/etc/group":
						if err := unix.Lstat(filepath.Join(dir, filepath.Base(path)), st); err != nil {
							return err
						}
						st.Uid = 0 // Simulate the trusted system owner.
					default:
						t.Fatal("unexpected account path")
					}
					return nil
				}}
				late := false
				lookup := accountLookup{
					account: func(name string) (*user.User, error) {
						if late && change == "account" {
							return &user.User{Username: name}, nil
						}
						if late && change == "wrong absence" {
							return nil, user.UnknownUserError("other")
						}
						return nil, user.UnknownUserError(name)
					},
					group: func(name string) (*user.Group, error) {
						if late && change == "group" {
							return &user.Group{Name: name}, nil
						}
						if late && change == "lookup error" {
							return nil, errors.New("private account details")
						}
						return nil, user.UnknownGroupError(name)
					},
				}
				f := newFirstInstall(t, family)
				f.engine.pristine = func(ctx context.Context, _ string) error {
					if !probe.verifyAgentAccounts(ctx, lookup, nil) {
						t.Fatal("clean negative control refused")
					}
					return nil
				}
				run := f.engine.run
				f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
					if check {
						return run(ctx, plan, file, check, confirm)
					}
					if err := confirm(); err != nil {
						t.Fatal("clean authorization refused", err)
					}
					late = true
					if probe.verifyAgentAccounts(ctx, lookup, func() bool {
						if change != "passwd" && change != "group file" {
							t.Fatal("uncertain account lookup reached final authorization")
						}
						name := strings.TrimSuffix(change, " file")
						if err := files.WriteFile("next", []byte("fixture\n"), 0600); err != nil {
							t.Fatal(err)
						}
						if err := files.Rename("next", name); err != nil {
							t.Fatal(err)
						}
						return true
					}) {
						t.Fatal("agent could reuse a late account or stale inventory")
					}
					return errGuard
				}
				output, err := f.attempt(t.Context(), f.token)
				if !late || !errors.Is(err, errPending) || !errors.Is(err, errGuard) ||
					strings.Contains(output+err.Error(), "private account details") || !slices.Equal(f.calls, []string{"check"}) {
					t.Fatal("account change lost recovery state or reached native execution")
				}
				f.assertFiles(intentName)
				late = false
				if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
					t.Fatal("later account absence allowed replay")
				}
			})
		}
	}
}

func TestFirstInstallPreservesChangedPackageInventory(t *testing.T) {
	for family, database := range map[string]string{"deb": debDatabase, "rpm": rpmDatabase} {
		cases := []string{"before authorization", "replacement", "edit", "missing", "untrusted", "read only"}
		if family == "deb" {
			cases = append(cases, "updates changed", "updates linked", "late update entry")
		} else {
			cases = append(cases, "late WAL", "late rollback journal", "late shared memory")
		}
		for _, change := range cases {
			t.Run(family+"/"+change, func(t *testing.T) {
				f := newFirstInstall(t, family)
				probe := fakeHostProbe(t, "", false)
				stat := probe.lstat
				late := false
				probe.emptyUpdates = func(path string, _ fileIdentity) bool {
					return path == debUpdates && !(late && change == "late update entry")
				}
				probe.lstat = func(path string, st *unix.Stat_t) error {
					err := stat(path, st)
					if late {
						switch path {
						case rpmDatabase + "-wal", rpmDatabase + "-journal", rpmDatabase + "-shm":
							if change == "late WAL" && path == rpmDatabase+"-wal" ||
								change == "late rollback journal" && path == rpmDatabase+"-journal" ||
								change == "late shared memory" && path == rpmDatabase+"-shm" {
								*st = unix.Stat_t{Mode: unix.S_IFREG | 0600, Nlink: 1, Size: 1}
								return nil
							}
						case database:
							switch change {
							case "before authorization", "replacement":
								st.Ino++
							case "edit":
								st.Mtim.Nsec++
							case "missing":
								return unix.ENOENT
							case "untrusted":
								st.Mode |= 0020
							case "read only":
								st.Atim.Nsec++
							}
						case debUpdates:
							switch change {
							case "updates changed":
								st.Ctim.Nsec++
							case "updates linked":
								st.Mode = unix.S_IFLNK | 0777
							}
						}
					}
					return err
				}
				run := f.engine.run
				f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
					if check {
						return run(ctx, plan, file, check, confirm)
					}
					before, ok := probe.dispatchInventory(family)
					if !ok || !before.current(probe) {
						t.Fatal("initial inventory refused")
					}
					late = change == "before authorization"
					if !before.current(probe) {
						return errGuard
					}
					if err := confirm(); err != nil {
						t.Fatal("clean authorization refused", err)
					}
					late = true
					if !before.current(probe) {
						return errGuard
					}
					return run(ctx, plan, file, check, confirm)
				}
				output, err := f.attempt(t.Context(), f.token)
				if change == "read only" {
					if err != nil || !slices.Equal(f.calls, []string{"check", "apply"}) {
						t.Fatal("ordinary inventory read blocked dispatch", err)
					}
					f.assertFiles(intentName, outcomeName)
					return
				}
				if !late || !errors.Is(err, errGuard) || !errors.Is(err, errPending) || strings.Contains(output+err.Error(), database) ||
					!slices.Equal(f.calls, []string{"check"}) {
					t.Fatal("changed package inventory allowed execution or lost recovery state")
				}
				f.assertFiles(intentName)
				late = false
				if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
					t.Fatal("restored inventory allowed replay")
				}
			})
		}
	}
}
