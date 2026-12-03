//go:build linux

package system

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

func nativeUpdateDEBDependencies(raw []byte, packageName string) (string, error) {
	if _, err := parseAuthenticatedDEBControl(raw); err != nil {
		return "", err
	}
	fields := map[string]string{}
	previous := ""
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			fields[previous] += " " + strings.TrimSpace(line)
			continue
		}
		key, value, _ := strings.Cut(line, ":")
		previous = strings.ToLower(key)
		fields[previous] = strings.TrimSpace(value)
	}
	other := baseNativePackageName
	if packageName == baseNativePackageName {
		other = compatibilityNativePackageName
	}
	for _, key := range []string{"conflicts", "breaks", "replaces"} {
		if value := fields[key]; value != "" && value != other {
			return "", errors.New("native DEB declares an unreviewed package relationship")
		}
	}
	if value := fields["provides"]; value != "" && value != packageName {
		return "", errors.New("native DEB declares a foreign provided identity")
	}
	dependency := map[string]string{"depends": fields["depends"], "pre-depends": fields["pre-depends"]}
	raw, err := json.Marshal(dependency)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}
func nativeUpdateRPMStrings(header authenticatedRPMHeader, tag uint32) ([]string, error) {
	entry, ok := header.entries[tag]
	if !ok {
		return nil, nil
	}
	if (entry.kind != 6 && entry.kind != 8) || entry.count < 1 || entry.count > 4096 || entry.end <= entry.offset || uint64(entry.end) > uint64(len(header.data)) {
		return nil, errors.New("native RPM dependency string array is invalid")
	}
	data := header.data[entry.offset:entry.end]
	if data[len(data)-1] != 0 {
		return nil, errors.New("native RPM string array is unterminated")
	}
	values := strings.Split(string(data[:len(data)-1]), "\x00")
	if len(values) != int(entry.count) {
		return nil, errors.New("native RPM string count differs")
	}
	return values, nil
}
func nativeUpdateRPMScript(header authenticatedRPMHeader, tag uint32) ([]byte, error) {
	entry, ok := header.entries[tag]
	if !ok || entry.kind != 6 || entry.count != 1 || entry.end <= entry.offset || entry.end-entry.offset <= 1 || entry.end-entry.offset > maximumAPKLifecycleScriptBytes+1 || uint64(entry.end) > uint64(len(header.data)) {
		return nil, errors.New("native RPM lifecycle script is missing or excessive")
	}
	raw := header.data[entry.offset : entry.end-1]
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("native RPM lifecycle script contains embedded NUL")
	}
	return append([]byte(nil), raw...), nil
}
func nativeUpdateRPMDependencies(header authenticatedRPMHeader, packageName string) (string, error) {
	names, err := nativeUpdateRPMStrings(header, 1049)
	if err != nil {
		return "", err
	}
	versions, err := nativeUpdateRPMStrings(header, 1050)
	if err != nil {
		return "", err
	}
	flags, ok := header.entries[1048]
	if !ok || flags.kind != 4 || int(flags.count) != len(names) || len(names) != len(versions) {
		return "", errors.New("native RPM requirements are incomplete")
	}
	type requirement struct {
		Name       string
		Version    string
		Comparison uint32
	}
	requirements := []requirement{}
	for index, name := range names {
		value := binary.BigEndian.Uint32(header.data[flags.offset+uint32(index)*4:])
		// These describe the native payload/interpreter mechanism, not removable
		// external package dependencies. The native manager still validates them.
		if strings.HasPrefix(name, "rpmlib(") || name == "/bin/sh" {
			continue
		}
		requirements = append(requirements, requirement{name, versions[index], value & 14})
	}
	sort.Slice(requirements, func(i, j int) bool {
		if requirements[i].Name != requirements[j].Name {
			return requirements[i].Name < requirements[j].Name
		}
		if requirements[i].Version != requirements[j].Version {
			return requirements[i].Version < requirements[j].Version
		}
		return requirements[i].Comparison < requirements[j].Comparison
	})
	other := baseNativePackageName
	if packageName == baseNativePackageName {
		other = compatibilityNativePackageName
	}
	for tag := range map[uint32]bool{1047: true, 1054: true} {
		values, err := nativeUpdateRPMStrings(header, tag)
		if err != nil {
			return "", err
		}
		for _, value := range values {
			if tag == 1054 {
				if value != other {
					return "", errors.New("native RPM declares a foreign conflict")
				}
			} else if value != packageName && value != packageName+"(x86-64)" {
				return "", errors.New("native RPM declares a foreign provided identity")
			}
		}
	}
	raw, err := json.Marshal(requirements)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}
