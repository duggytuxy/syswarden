//go:build linux

package system

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

type debFinishInventory struct {
	Package     string `json:"package"`
	Version     string `json:"version,omitempty"`
	OtherSHA256 string `json:"other_sha256"`
	OtherCount  int    `json:"other_count"`
}

// Hash complete foreign paragraphs, including native package selections,
// every control field and continuations. Package ordering has no significance.
func debFinishStatusInventory(raw []byte, selected string) (debFinishInventory, error) {
	var empty debFinishInventory
	if !validNativeProductPackageName(selected) || len(raw) == 0 || len(raw) > 64<<20 || raw[len(raw)-1] != '\n' || bytes.ContainsAny(raw, "\r\x00") {
		return empty, errors.New("Debian removal status database is incomplete")
	}
	out := debFinishInventory{Package: selected}
	seen := map[string]bool{}
	var foreign []string
	for _, paragraph := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n\n") {
		if paragraph == "" || len(paragraph) > 1<<20 || len(seen) >= 131072 {
			return empty, errors.New("Debian status paragraph is empty or exceeds its bound")
		}
		fields := map[string]string{}
		last := ""
		for _, line := range strings.Split(paragraph, "\n") {
			if line == "" {
				return empty, errors.New("Debian status paragraph contains an empty field")
			}
			if line[0] == ' ' || line[0] == '\t' {
				if last == "" || last == "status" || last == "package" || last == "architecture" || last == "version" {
					return empty, errors.New("Debian status identity contains a continuation")
				}
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok || !nativeHeaderFieldName(name) {
				return empty, errors.New("invalid Debian status field")
			}
			last = strings.ToLower(name)
			if _, exists := fields[last]; exists {
				return empty, errors.New("duplicate Debian status field")
			}
			fields[last] = strings.TrimSpace(value)
		}
		name, arch, version := fields["package"], fields["architecture"], fields["version"]
		if !nativeHeaderValue(name) || !nativeHeaderValue(arch) || !nativeHeaderValue(version) {
			return empty, errors.New("incomplete Debian package identity")
		}
		for _, char := range name {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune("+.-", char)) {
				return empty, errors.New("malformed Debian package name")
			}
		}
		key := name + ":" + arch
		if seen[key] {
			return empty, errors.New("duplicate Debian package registration")
		}
		seen[key] = true
		st := strings.Split(fields["status"], " ")
		if len(st) != 3 || !slices.Contains([]string{"install", "hold", "deinstall", "purge", "unknown"}, st[0]) || st[1] != "ok" || st[2] != "installed" && st[2] != "config-files" ||
			fields["triggers-pending"] != "" || fields["triggers-awaited"] != "" {
			return empty, errors.New("Debian package database contains incomplete state or pending triggers")
		}
		if validNativeProductPackageName(name) {
			if name != selected || out.Version != "" || arch != "amd64" || st[2] != "installed" {
				return empty, errors.New("Debian removal has ambiguous product registration")
			}
			row, err := parseNativeDEBRegistration([]byte(name+"\t"+fields["status"]+"\t"+version+"\t"+arch+"\n"), name)
			if err != nil {
				return empty, err
			}
			if row.Selection != "install" && row.Selection != "deinstall" && row.Selection != "purge" {
				return empty, errors.New("unexpected Debian removal selection")
			}
			out.Version = version
			continue
		}
		foreign = append(foreign, paragraph)
	}
	if len(foreign) == 0 {
		return empty, errors.New("no independent Debian package evidence")
	}
	slices.Sort(foreign)
	hash := sha256.New()
	for _, p := range foreign {
		hash.Write([]byte(p))
		hash.Write([]byte{0})
	}
	out.OtherSHA256 = hex.EncodeToString(hash.Sum(nil))
	out.OtherCount = len(foreign)
	return out, nil
}

func (before debFinishInventory) verifyRetired(after debFinishInventory) error {
	if !validNativeProductPackageName(before.Package) || before.Version == "" || before.OtherCount <= 0 || !validSHA256(before.OtherSHA256) ||
		after.Package != before.Package || after.Version != "" || after.OtherCount != before.OtherCount || after.OtherSHA256 != before.OtherSHA256 {
		return errors.New("Debian erasure lacks an original installed package and stable unrelated registrations")
	}
	return nil
}
