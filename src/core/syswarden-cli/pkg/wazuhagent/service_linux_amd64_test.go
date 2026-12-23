//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestWazuhServiceObservation(t *testing.T) {
	const identity = "Id=wazuh-agent.service\nLoadState=loaded\n"
	const active = "ActiveState=active\nSubState=running\n"
	for _, tc := range []struct {
		name, output, want string
	}{
		{"running", identity + active, "active/running"},
		{"exited", "SubState=exited\nActiveState=active\n" + identity, "active/exited"},
		{"failed", identity + "ActiveState=failed\nSubState=failed\n", "failed/failed"},
		{"inactive", identity + "ActiveState=inactive\nSubState=dead\n", "inactive/dead"},
		{"another unit", "Id=other.service\nLoadState=loaded\n" + active, unknownService},
		{"masked", "Id=wazuh-agent.service\nLoadState=masked\n" + active, unknownService},
		{"extra", identity + active + "private\n", unknownService},
		{"duplicate", identity + "ActiveState=active\nActiveState=running\n", unknownService},
		{"inconsistent", identity + "ActiveState=active\nSubState=dead\n", unknownService},
		{"transition", identity + "ActiveState=activating\nSubState=start\n", unknownService},
		{"truncated", identity + strings.TrimSuffix(active, "\n"), unknownService},
		{"diagnostic", identity + active, unknownService},
		{"overflow", identity + active, unknownService},
		{"failed query", identity + active, unknownService},
		{"cancelled", identity + active, unknownService},
		{"unsafe tool", identity + active, unknownService},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := hostProbe{
				lstat: func(path string, st *unix.Stat_t) error {
					st.Mode = unix.S_IFDIR | 0755
					if path == "/usr/bin/systemctl" {
						st.Mode, st.Size = unix.S_IFREG|0755, 1
						if tc.name == "unsafe tool" {
							st.Uid = 1
						}
					}
					return nil
				},
				run: func(cmd *exec.Cmd) error {
					args := []string{"/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show",
						"--property=Id,LoadState,ActiveState,SubState", "wazuh-agent.service"}
					env := []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C", "LANG=C", "PATH=/usr/bin"}
					if tc.name == "unsafe tool" || cmd.Path != args[0] || !slices.Equal(cmd.Args, args) ||
						!slices.Equal(cmd.Env, env) || cmd.Dir != "/" || cmd.Stdin != nil || cmd.Cancel == nil || cmd.WaitDelay != time.Second {
						t.Fatal("unexpected service query")
					}
					_, _ = io.WriteString(cmd.Stdout, tc.output)
					switch tc.name {
					case "cancelled":
						cancel()
					case "failed query":
						return errors.New("private diagnostic")
					case "diagnostic":
						_, _ = io.WriteString(cmd.Stderr, "private diagnostic")
					case "overflow":
						_, _ = cmd.Stdout.Write(make([]byte, 513))
					}
					return nil
				},
			}
			if got := p.serviceState(ctx); got != tc.want {
				t.Fatal("unexpected systemd unit state", got)
			}
		})
	}
}

func TestFirstInstallServiceObservation(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			calls := 0
			f.engine.service = func(context.Context) string {
				f.assertFiles(intentName, outcomeName)
				calls++
				if calls == 1 {
					return "inactive/dead"
				}
				return "active/exited"
			}
			if text, err := f.attempt(t.Context(), ""); err != nil || calls != 0 || strings.Contains(text, "unit state") {
				t.Fatal("absent agent preview queried a service", err)
			}
			for i, state := range []string{"inactive/dead", "active/exited"} {
				approval := ""
				if i == 0 {
					approval = f.token
				}
				text, err := f.attempt(t.Context(), approval)
				if err != nil || calls != i+1 || !strings.Contains(text, "unit state is "+state) ||
					!strings.Contains(text, "enrollment, connectivity and log delivery remain unverified") ||
					!slices.Equal(f.calls, []string{"check", "apply"}) {
					t.Fatal("service observation changed the installation or misreported another outcome", err)
				}
			}
			f.engine.service = func(context.Context) string {
				f.host.ConfigPresent = false
				return "active/running"
			}
			if text, err := f.attempt(t.Context(), ""); !errors.Is(err, errStale) || text != "" {
				t.Fatal("registration changed during observation", err)
			}
		})
	}
}

type serviceDeadline struct {
	context.Context
	at time.Time
}

func (d serviceDeadline) Deadline() (time.Time, bool) { return d.at, true }

func TestWazuhServiceDeadlineAndHostReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		i := installer{service: func(context.Context) string { calls++; return "active/running" }}
		if i.observeService(serviceDeadline{t.Context(), time.Now().Add(15 * time.Second)}) != unknownService || calls != 0 {
			t.Fatal("optional query spent reserved verification time")
		}
		ctx := serviceDeadline{t.Context(), time.Now().Add(time.Second)}
		p := hostProbe{
			lstat: func(path string, st *unix.Stat_t) error {
				st.Mode = unix.S_IFDIR | 0755
				if path == "/usr/bin/systemctl" {
					st.Mode, st.Size = unix.S_IFREG|0755, 1
				}
				return nil
			},
			run: func(cmd *exec.Cmd) error {
				calls++
				_, _ = io.WriteString(cmd.Stdout, "Id=wazuh-agent.service\nLoadState=loaded\nActiveState=active\nSubState=running\n")
				time.Sleep(time.Second)
				return nil
			},
		}
		if p.serviceState(ctx) != unknownService || calls != 1 || ctx.Err() != nil {
			t.Fatal("late service result accepted")
		}
		if p.serviceState(ctx) != unknownService || calls != 1 {
			t.Fatal("query started after deadline")
		}
	})
}
