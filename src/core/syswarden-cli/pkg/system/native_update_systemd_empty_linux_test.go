//go:build linux

package system

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestNativeUpdateTypedEmptyPropertiesRejectAmbiguousEvidence(t *testing.T) {
	for _, signature := range []string{"a(sasbttttuii)", "a(sb)"} {
		valid := `{"type":"` + signature + `","data":[]}`
		for _, entry := range []struct {
			raw   string
			valid bool
		}{
			{valid, true}, {" { \"type\" : \"" + signature + "\", \"data\" : [ ] } ", true},
			{strings.Replace(valid, `[]`, `null`, 1), false}, {strings.Replace(valid, `[]`, `["unexpected"]`, 1), false},
			{strings.Replace(valid, `[]`, `[] ,"unknown":true`, 1), false}, {strings.Replace(valid, `[]`, `[],"data":[]`, 1), false},
			{strings.Replace(valid, signature, "as", 1), false}, {valid + valid, false}, {valid[:len(valid)-1], false},
		} {
			if nativeUpdateEmptyUnitProperty([]byte(entry.raw), signature) != entry.valid {
				t.Fatal("wrong typed empty property decision", entry.raw)
			}
		}
	}
	if nativeUpdateEmptyUnitProperty([]byte(`{"type":"s","data":[]}`), "s") {
		t.Fatal("unsupported typed property admitted")
	}
}
func nativeUpdateEmptyPropertyFixture() string {
	values := map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled", "FragmentPath": "/etc/systemd/system/syswarden-core.service", "NeedDaemonReload": "no", "ExecStart": "original-command"}
	var raw strings.Builder
	for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
		if nativeUpdateEmptyUnitPropertyType(key) != "" && key != "ExecStart" {
			continue
		}
		raw.WriteString(key + "=" + values[key] + "\n")
	}
	return raw.String()
}
func TestNativeUpdateMissingArraysNeedIndependentTypedManagerRead(t *testing.T) {
	for _, change := range []string{"complete", "nonempty", "missing-row", "duplicate-field", "unknown-type", "read-error", "security-omitted", "unknown-line", "canceled"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if change == "canceled" {
				cancel()
			}
			raw := nativeUpdateEmptyPropertyFixture()
			if change == "security-omitted" {
				raw = strings.Replace(raw, "NoNewPrivileges=\n", "", 1)
			}
			if change == "unknown-line" {
				raw += "Unknown=\n"
			}
			calls := 0
			read := func(ctx context.Context, program string, args ...string) ([]byte, error) {
				calls++
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if calls == 1 {
					if program != "/usr/bin/systemctl" {
						t.Fatal("unexpected manager reader")
					}
					return []byte(raw), nil
				}
				expected := []string{"--system", "--no-pager", "--json=short", "--auto-start=no", "--allow-interactive-authorization=no", "get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1/unit/syswarden_2dcore_2eservice", "org.freedesktop.systemd1.Service", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "EnvironmentFiles"}
				if calls != 2 || program != "/usr/bin/busctl" || !reflect.DeepEqual(args, expected) || !nativeUpdateBusctlReadArguments(args) {
					t.Fatal("unexpected typed query", program, args)
				}
				if change == "read-error" {
					return nil, errors.New("synthetic unavailable manager")
				}
				var response strings.Builder
				for _, key := range expected[9:] {
					response.WriteString(`{"type":"` + nativeUpdateEmptyUnitPropertyType(key) + `","data":[]}` + "\n")
				}
				typed := response.String()
				switch change {
				case "nonempty":
					typed = strings.Replace(typed, `[]`, `["unexpected"]`, 1)
				case "missing-row":
					typed = strings.SplitN(typed, "\n", 2)[1]
				case "duplicate-field":
					typed = strings.Replace(typed, `[]`, `[],"data":[]`, 1)
				case "unknown-type":
					typed = strings.Replace(typed, "a(sasbttttuii)", "as", 1)
				}
				return []byte(typed), nil
			}
			complete, err := nativeUpdateReadUnitProperties(ctx, "syswarden-core.service", read)
			if (err == nil) != (change == "complete") {
				t.Fatal("wrong missing-array observation", err)
			}
			if err == nil {
				if _, _, _, err := nativeUpdateUnitPropertiesRecord(complete); err != nil {
					t.Fatal(err)
				}
			}
			if (change == "security-omitted" || change == "unknown-line") && calls != 1 {
				t.Fatal("unsupported manager state queried further")
			}
		})
	}
}

func TestNativeUpdateTypedManagerQueryCannotChangeServiceState(t *testing.T) {
	args := []string{"--system", "--no-pager", "--json=short", "--auto-start=no", "--allow-interactive-authorization=no", "get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1/unit/cron_2eservice", "org.freedesktop.systemd1.Service", "ExecStartPre"}
	if !nativeUpdateBusctlReadArguments(args) {
		t.Fatal("fixed read query refused")
	}
	for index := range args {
		changed := append([]string(nil), args...)
		changed[index] = "unreviewed"
		if nativeUpdateBusctlReadArguments(changed) {
			t.Fatal("changed typed query accepted", index)
		}
	}
	if nativeUpdateBusctlReadArguments(append(args, "ExecStartPre")) || nativeUpdateBusctlReadArguments(args[:9]) {
		t.Fatal("duplicate or missing property query accepted")
	}
}
