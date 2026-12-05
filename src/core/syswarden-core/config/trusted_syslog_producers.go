package config

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ParseTrustedSyslogProducers grants exact kernel-reported executable and UID
// pairs. Root is permitted only for an explicitly selected executable. A log
// tag, program name, file owner or relay UID never supplies original authority.
// Keep the independently built CLI and core contracts identical.
func ParseTrustedSyslogProducers(raw string) (map[string]uint32, error) {
	grants := make(map[string]uint32)
	if raw == "" {
		return grants, nil
	}
	if len(raw) > 16384 || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return nil, fmt.Errorf("trusted syslog producers contain invalid or excessive data")
	}
	entries := strings.Fields(raw)
	if len(entries) > 32 || strings.Join(entries, " ") != raw {
		return nil, fmt.Errorf("trusted syslog producers require at most 32 single-space-separated executable=UID grants")
	}
	for _, entry := range entries {
		executable, encoded, found := strings.Cut(entry, "=")
		if !found || len(executable) > 4096 || !filepath.IsAbs(executable) || filepath.Clean(executable) != executable || executable == "/" || strings.ContainsAny(executable, "*?[]\\") {
			return nil, fmt.Errorf("trusted syslog executable must be an exact absolute canonical path")
		}
		uid, err := strconv.ParseUint(encoded, 10, 32)
		if err != nil || uid == 65534 || uid == 4294967295 || strconv.FormatUint(uid, 10) != encoded {
			return nil, fmt.Errorf("trusted syslog UID must be canonical and explicitly mapped")
		}
		if _, exists := grants[executable]; exists {
			return nil, fmt.Errorf("trusted syslog executable is duplicated")
		}
		grants[executable] = uint32(uid)
	}
	return grants, nil
}
