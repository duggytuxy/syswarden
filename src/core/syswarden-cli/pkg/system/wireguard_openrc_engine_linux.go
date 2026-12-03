//go:build linux

package system

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- APK v2 Q1 records require SHA-1 compatibility.
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

type openRCPolicyEngineAsset struct {
	name     string
	mode     uint32
	checksum [sha1.Size]byte
}

// Native service exclusion depends on the installed engine and its sourced
// helpers, not just the service definition. Pin package-owned bytes as part of
// every host observation; never run an unknown administrator replacement.
func openRCPolicyEngineAssets(database []byte) ([]openRCPolicyEngineAsset, error) {
	if bytes.ContainsAny(database, "\x00\r") {
		return nil, errors.New("invalid APK engine ownership database")
	}
	var record []string
	for _, raw := range strings.Split(string(database), "\n\n") {
		lines := strings.Split(strings.Trim(raw, "\n"), "\n")
		if len(lines) == 1 && lines[0] == "" {
			continue
		}
		names := 0
		match := false
		for _, line := range lines {
			if len(line) < 2 || line[1] != ':' {
				return nil, errors.New("malformed APK engine ownership record")
			}
			if strings.HasPrefix(line, "P:") {
				names++
				match = line == "P:openrc"
			}
		}
		if names != 1 {
			return nil, errors.New("ambiguous APK engine package name")
		}
		if match {
			if record != nil {
				return nil, errors.New("duplicate OpenRC package")
			}
			record = lines
		}
	}
	if record == nil {
		return nil, errors.New("OpenRC engine has no installed package record")
	}
	version, architecture := "", ""
	for _, line := range record {
		switch line[:2] {
		case "V:":
			if version != "" {
				return nil, errors.New("ambiguous OpenRC engine version")
			}
			version = line[2:]
		case "A:":
			if architecture != "" {
				return nil, errors.New("ambiguous OpenRC engine architecture")
			}
			architecture = line[2:]
		}
	}
	// These native engines have the independently verified per-service flock
	// and start_pre contracts. Package ownership alone does not qualify a new
	// engine version; preserve state until its exclusion behavior is reviewed.
	if architecture != "x86_64" || version != "0.62.6-r0" && version != "0.63.2-r0" {
		return nil, errors.New("OpenRC engine version is outside the qualified policy-fence contract")
	}
	assets := map[string]openRCPolicyEngineAsset{}
	directory, name, mode, checksum := "", "", "", ""
	finish := func() error {
		if name == "" {
			return nil
		}
		full := path.Join(directory, name)
		if _, duplicate := assets[full]; duplicate {
			return errors.New("duplicate OpenRC engine file")
		}
		if directory == "" || path.Clean(directory) != directory || strings.HasPrefix(directory, "/") || strings.Contains(directory, "..") || path.Base(name) != name {
			return errors.New("unsafe OpenRC package path")
		}
		// Entries not needed by this fixed service contract remain untouched.
		if mode == "" {
			mode = "0:0:644"
		}
		parts := strings.Split(mode, ":")
		if len(parts) != 3 || parts[0] != "0" || parts[1] != "0" {
			return errors.New("unexpected OpenRC engine ownership")
		}
		permissions, err := strconv.ParseUint(parts[2], 8, 32)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(checksum, "Q1") {
			return errors.New("missing OpenRC package checksum")
		}
		sum, err := base64.StdEncoding.Strict().DecodeString(checksum[2:])
		if err != nil || len(sum) != sha1.Size {
			return errors.New("invalid OpenRC package checksum")
		}
		asset := openRCPolicyEngineAsset{name: full, mode: uint32(permissions)}
		copy(asset.checksum[:], sum)
		assets[full] = asset
		return nil
	}
	for _, line := range record {
		switch line[:2] {
		case "F:":
			if err := finish(); err != nil {
				return nil, err
			}
			directory = line[2:]
			name, mode, checksum = "", "", ""
		case "R:":
			if err := finish(); err != nil {
				return nil, err
			}
			name, mode, checksum = line[2:], "", ""
		case "a:":
			if name == "" || mode != "" {
				return nil, errors.New("ambiguous OpenRC file mode")
			}
			mode = line[2:]
		case "Z:":
			if name == "" || checksum != "" {
				return nil, errors.New("ambiguous OpenRC file checksum")
			}
			checksum = line[2:]
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	selected := []openRCPolicyEngineAsset{}
	choose := func(options ...string) error {
		found := 0
		var selectedAsset openRCPolicyEngineAsset
		for _, name := range options {
			if asset, ok := assets[name]; ok {
				found++
				selectedAsset = asset
			}
		}
		if found != 1 {
			return fmt.Errorf("OpenRC engine ownership requires one supported entry for %s", options[0])
		}
		if selectedAsset.mode != 0644 && selectedAsset.mode != 0755 {
			return errors.New("unsupported OpenRC engine permissions")
		}
		selected = append(selected, selectedAsset)
		return nil
	}
	for _, name := range []string{"sbin/openrc-run", "sbin/rc-service"} {
		if err := choose(name); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"librc.so.1", "libeinfo.so.1"} {
		if err := choose("usr/lib/"+name, "lib/"+name); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"openrc-run.sh", "functions.sh", "rc-functions.sh", "rc-cgroup.sh", "runit.sh", "s6.sh", "start-stop-daemon.sh", "supervise-daemon.sh"} {
		if err := choose("usr/libexec/rc/sh/"+name, "lib/rc/sh/"+name); err != nil {
			return nil, err
		}
	}
	return selected, nil
}
func attestOpenRCPolicyEngine(r *nativeOpenRCRead, database []byte) error {
	assets, err := openRCPolicyEngineAssets(database)
	if err != nil {
		return err
	}
	for _, asset := range assets {
		wire, err := r.file(asset.name, 4<<20)
		if err != nil {
			return err
		}
		actual := sha1.Sum(wire) // #nosec G401 -- Compare native bytes with their APK v2 Q1 ownership record.
		proof := r.proofs[asset.name]
		if actual != asset.checksum || uint32(proof.identity.Mode().Perm()) != asset.mode {
			return fmt.Errorf("OpenRC engine input differs from its installed package: %s", asset.name)
		}
	}
	return nil
}
