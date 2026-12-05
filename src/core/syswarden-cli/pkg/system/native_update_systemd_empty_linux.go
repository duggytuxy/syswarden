//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Stock systemctl prints each Exec*/EnvironmentFiles array member separately,
// so an empty array produces no line even with --all. Absence is not evidence:
// recover only these known arrays through an explicit typed manager query.
func nativeUpdateEmptyUnitPropertyType(name string) string {
	switch name {
	case "ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost":
		return "a(sasbttttuii)"
	case "EnvironmentFiles":
		return "a(sb)"
	default:
		return ""
	}
}
func nativeUpdateEmptyUnitProperty(raw []byte, signature string) bool {
	if signature != "a(sasbttttuii)" && signature != "a(sb)" {
		return false
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return false
	}
	// This closed stock encoding rejects unknown or duplicate fields, another
	// signature, null, nonempty arrays, trailing data and truncated observations.
	return compact.String() == `{"type":"`+signature+`","data":[]}`
}
func nativeUpdateReadUnitProperties(ctx context.Context, unit string, read func(context.Context, string, ...string) ([]byte, error)) ([]byte, error) {
	if ctx == nil || read == nil || len(unit) > 64 || !strings.HasSuffix(unit, ".service") {
		return nil, errors.New("native manager property reader is incomplete")
	}
	for _, ch := range unit {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' || ch == '_') {
			return nil, errors.New("native manager unit name is invalid")
		}
	}
	raw, err := read(ctx, "/usr/bin/systemctl", "--no-pager", "show", "--all", "--property="+nativeUpdateUnitProperties, unit)
	if err != nil {
		return nil, err
	}
	values, _, _, err := nativeUpdateUnitPropertyLines(raw)
	if err != nil {
		return nil, err
	}
	if values["LoadState"] != "loaded" {
		return raw, nil
	}
	var missing []string
	for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
		if _, exists := values[key]; exists {
			continue
		}
		if nativeUpdateEmptyUnitPropertyType(key) == "" {
			return nil, fmt.Errorf("native loaded service omits required property %s", key)
		}
		missing = append(missing, key)
	}
	if len(missing) == 0 {
		return raw, nil
	}
	object := "/org/freedesktop/systemd1/unit/" + strings.NewReplacer("_", "_5f", "-", "_2d", ".", "_2e").Replace(unit)
	args := []string{"--system", "--no-pager", "--json=short", "--auto-start=no", "--allow-interactive-authorization=no", "get-property", "org.freedesktop.systemd1", object, "org.freedesktop.systemd1.Service"}
	args = append(args, missing...)
	typed, err := read(ctx, "/usr/bin/busctl", args...)
	if err != nil {
		return nil, err
	}
	if len(typed) == 0 || len(typed) > 64<<10 || typed[len(typed)-1] != '\n' {
		return nil, errors.New("native typed service property response is incomplete")
	}
	rows := bytes.Split(bytes.TrimSuffix(typed, []byte{'\n'}), []byte{'\n'})
	if len(rows) != len(missing) {
		return nil, errors.New("native typed service property count differs")
	}
	complete := bytes.Clone(raw)
	for i, key := range missing {
		if !nativeUpdateEmptyUnitProperty(rows[i], nativeUpdateEmptyUnitPropertyType(key)) {
			return nil, fmt.Errorf("native missing property %s is not an independently verified empty array", key)
		}
		complete = append(complete, []byte(key+"=\n")...)
	}
	if _, _, _, err := nativeUpdateUnitPropertiesRecord(complete); err != nil {
		return nil, err
	}
	return complete, ctx.Err()
}

func nativeUpdateBusctlReadArguments(args []string) bool {
	prefix := []string{"--system", "--no-pager", "--json=short", "--auto-start=no", "--allow-interactive-authorization=no", "get-property", "org.freedesktop.systemd1"}
	if len(args) < 10 || len(args) > 16 {
		return false
	}
	for index, expected := range prefix {
		if args[index] != expected {
			return false
		}
	}
	if args[8] != "org.freedesktop.systemd1.Service" {
		return false
	}
	known := false
	for _, unit := range []string{"syswarden-core.service", "syswarden-firewall.service", "nftables.service", "firewalld.service", "iptables.service", "ip6tables.service", "cron.service", "crond.service", "sshd.service"} {
		object := "/org/freedesktop/systemd1/unit/" + strings.NewReplacer("_", "_5f", "-", "_2d", ".", "_2e").Replace(unit)
		known = known || args[7] == object
	}
	if !known {
		return false
	}
	seen := map[string]bool{}
	for _, property := range args[9:] {
		if nativeUpdateEmptyUnitPropertyType(property) == "" || seen[property] {
			return false
		}
		seen[property] = true
	}
	return true
}
