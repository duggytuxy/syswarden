//go:build linux

package sshpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func sshCredentialFixture(pid, uid uint32) []byte {
	wire, _ := json.Marshal(map[string]any{"type": "a{sv}", "data": []any{map[string]any{"ProcessID": map[string]any{"type": "u", "data": pid}, "UnixUserID": map[string]any{"type": "u", "data": uid}}}})
	return wire
}

func TestSSHManagerCredentialTupleStrictness(t *testing.T) {
	valid := string(sshCredentialFixture(1, 0))
	for _, wire := range []string{
		valid, string(sshCredentialFixture(2, 0)), string(sshCredentialFixture(1, 1000)),
		strings.Replace(valid, "\"ProcessID\":{\"data\":1,\"type\":\"u\"}", "\"ProcessID\":{\"data\":null,\"type\":\"u\"}", 1),
		strings.Replace(valid, "\"ProcessID\":{\"data\":1,\"type\":\"u\"}", "\"ProcessID\":{\"data\":1,\"type\":\"s\"}", 1),
		strings.Replace(valid, "\"ProcessID\":", "\"ProcessID\":{\"type\":\"u\",\"data\":1},\"ProcessID\":", 1),
		strings.Replace(valid, "\"UnixUserID\"", "\"Unknown\"", 1),
		strings.Replace(valid, "\"data\":1,", "\"data\":4294967296,", 1),
		strings.Replace(valid, "\"data\":1,", "\"data\":[1],", 1), valid + "{}",
		`{"type":"a{sv}","data":[{"ProcessFD":{"type":"h","data":{"fd":1,"path":"forged-pidfd"}}}]}`,
	} {
		err := verifySSHManagerCredentials([]byte(wire))
		if (wire == valid) != (err == nil) {
			t.Fatal("credential tuple accepted wrong authority", wire, err)
		}
	}
	optional := strings.Replace(valid, "\"ProcessID\":", "\"ProcessFD\":{\"type\":\"h\",\"data\":{\"fd\":5,\"path\":\"synthetic unused metadata\"}},\"ProcessID\":", 1)
	if err := verifySSHManagerCredentials([]byte(optional)); err != nil {
		t.Fatal("optional FD metadata changed credential authority", err)
	}
}

func TestSSHStartupCredentialQueriesKeepBothBoundaries(t *testing.T) {
	for _, scenario := range []string{"valid", "before-pid", "after-uid", "missing-uid", "query-error", "cancel", "invalid-unit"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			execute := func(_ context.Context, key string) ([]byte, error) {
				calls = append(calls, key)
				if key != "manager-credentials" {
					if scenario == "query-error" {
						return nil, errors.New("fixture query failed")
					}
					if scenario == "cancel" {
						cancel()
					}
					return []byte("exact typed property"), nil
				}
				if scenario == "before-pid" && len(calls) == 1 {
					return sshCredentialFixture(2, 0), nil
				}
				if scenario == "after-uid" && len(calls) == 3 {
					return sshCredentialFixture(1, 1000), nil
				}
				if scenario == "missing-uid" {
					return []byte(`{"type":"a{sv}","data":[{"ProcessID":{"type":"u","data":1}}]}`), nil
				}
				return sshCredentialFixture(1, 0), nil
			}
			unit := "ssh.service"
			if scenario == "invalid-unit" {
				unit = "other.service"
			}
			wire, err := querySSHStartupWithCredentials(ctx, unit, execute)
			if scenario == "valid" {
				if err != nil || string(wire) != "exact typed property" || !reflect.DeepEqual(calls, []string{"manager-credentials", "ssh.service", "manager-credentials"}) {
					t.Fatal(calls, err)
				}
			} else if err == nil || wire != nil {
				t.Fatal("invalid tuple/query retained authority", scenario, calls)
			}
			if scenario == "query-error" && len(calls) != 3 {
				t.Fatal("query failure skipped final identity check")
			}
		})
	}
}

func TestSSHBatchedManagerPreservesCompleteObservations(t *testing.T) {
	for _, scenario := range []string{"valid", "aliases", "missing-block", "extra-block", "wrong-order", "duplicate-property", "second-pass-drift", "guard-drift"} {
		t.Run(scenario, func(t *testing.T) {
			units := sshManagerFixture("ssh.service", "", true, false, scenario == "aliases")
			digest := strings.Repeat("a", 64)
			expected, err := observeSSHSystemdSnapshot(t.Context(), digest, sshFixtureQuery(units), func() error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			calls, checks := 0, 0
			query := func(_ context.Context, key string) ([]byte, error) {
				calls++
				first, second := "ssh.service", "sshd.service"
				if key == "ssh-sockets" {
					first, second = "ssh.socket", "sshd.socket"
				} else if key != "ssh-services" {
					t.Fatal("unexpected grouped query", key)
				}
				if scenario == "second-pass-drift" && calls == 3 {
					units[first]["InvocationID"] = strings.Repeat("b", 32)
				}
				a, b := sshUnitWire(units[first]), sshUnitWire(units[second])
				switch scenario {
				case "missing-block":
					return a, nil
				case "extra-block":
					return append(append(append(append([]byte{}, a...), '\n'), b...), append([]byte{'\n'}, b...)...), nil
				case "wrong-order":
					a, b = b, a
				case "duplicate-property":
					a = append(a, []byte("ControlPID=0\n")...)
				}
				return append(append(a, '\n'), b...), nil
			}
			guard := func() error {
				checks++
				if scenario == "guard-drift" && checks == 2 {
					return ErrInventoryChanged
				}
				return nil
			}
			actual, err := observeSSHBatchedSystemdSnapshot(t.Context(), digest, query, guard)
			positive := scenario == "valid" || scenario == "aliases"
			if positive {
				if err != nil || !reflect.DeepEqual(actual, expected) || calls != 4 || checks != 9 {
					t.Fatal("grouped observation differs", calls, checks, err)
				}
			} else if err == nil {
				t.Fatal("ambiguous or changed grouped observation accepted", scenario)
			}
		})
	}
}

func TestSSHGroupedQueriesKeepFixedArguments(t *testing.T) {
	f := newInventoryFixture(t, includeDropIns)
	tool := &sshSystemctl{file: f.root}
	for _, pair := range []struct{ key, properties, first, second string }{{"ssh-services", sshSystemdService, "ssh.service", "sshd.service"}, {"ssh-sockets", sshSystemdSocket, "ssh.socket", "sshd.socket"}} {
		command, err := tool.command(t.Context(), pair.key)
		want := []string{"/proc/self/fd/3", "--system", "--no-pager", "--no-ask-password", "show", "--all", "--property=" + pair.properties, pair.first, pair.second}
		if err != nil || !reflect.DeepEqual(command.Args, want) || len(command.ExtraFiles) != 1 || command.ExtraFiles[0] != f.root || command.Dir != "/" || !reflect.DeepEqual(command.Env, []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}) {
			t.Fatal("group query escaped fixed boundary", err)
		}
	}
	bus := &sshBusctl{file: f.root}
	command, err := bus.command(t.Context(), "manager-credentials")
	want := []string{"/proc/self/fd/3", "--address=unix:path=/run/dbus/system_bus_socket", "--no-pager", "--json=short", "--timeout=5", "--auto-start=no", "--allow-interactive-authorization=no", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionCredentials", "s", "org.freedesktop.systemd1"}
	if err != nil || !reflect.DeepEqual(command.Args, want) || len(command.ExtraFiles) != 1 || command.ExtraFiles[0] != f.root || command.Dir != "/" || !reflect.DeepEqual(command.Env, []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}) {
		t.Fatal("credential query escaped fixed boundary", err)
	}
}
