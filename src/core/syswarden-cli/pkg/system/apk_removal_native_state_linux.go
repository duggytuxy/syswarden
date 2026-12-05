//go:build linux

package system

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

type apkRemovalNativeIdentity struct {
	PackageName      string
	InstalledVersion string
	APKChecksum      string
}

// attestAPKRemovalNativeState is a read-only terminal observation. The caller
// must independently retain the original package and world authority. A match
// does not authorize native erasure, prove payload/runtime cleanup, or establish
// continuous exclusion against a concurrent package-manager transaction.
func attestAPKRemovalNativeState(oldWorld, oldDatabase, newWorld, newDatabase []byte, selected apkRemovalNativeIdentity) error {
	original, err := apkRemovalOriginalDatabase(oldDatabase, selected)
	if err != nil {
		return err
	}
	current, _, err := apkExecutionDatabase(newDatabase, selected.PackageName, true)
	if err != nil {
		return fmt.Errorf("APK removal result database is invalid: %w", err)
	}
	for _, name := range nativeProductPackageNames {
		if current[name] != "" || name != selected.PackageName && original[name] != "" {
			return errors.New("APK removal has ambiguous original ownership or remaining product registration")
		}
	}
	if len(current) != len(original)-1 {
		return errors.New("APK removal changed unrelated package membership")
	}
	for name, record := range original {
		if name != selected.PackageName && current[name] != record {
			return fmt.Errorf("APK removal changed an unrelated installed package or dependency: %s", name)
		}
	}
	return attestAPKRemovalWorld(oldWorld, newWorld, selected)
}

func apkRemovalOriginalDatabase(database []byte, selected apkRemovalNativeIdentity) (map[string]string, error) {
	if !validNativeProductPackageName(selected.PackageName) || !validAPKRetentionChecksum(selected.APKChecksum) {
		return nil, errors.New("APK removal observation requires an exact selected native identity")
	}
	original, fields, err := apkExecutionDatabase(database, selected.PackageName, false)
	if err != nil {
		return nil, fmt.Errorf("APK removal original database is invalid: %w", err)
	}
	version, err := canonicalInstalledAPKVersionForName(fields["V"], selected.PackageName)
	if err != nil || version != selected.InstalledVersion || fields["A"] != "x86_64" ||
		fields["C"] != selected.APKChecksum || strings.Trim(fields["f"], "S") != "" {
		return nil, errors.New("APK removal original registration is not the healthy selected package")
	}
	for _, name := range nativeProductPackageNames {
		if name != selected.PackageName && original[name] != "" {
			return nil, errors.New("APK removal has ambiguous original package ownership")
		}
	}
	return original, nil
}

func attestAPKRemovalWorld(original, current []byte, selected apkRemovalNativeIdentity) error {
	retained, err := apkRemovalRetainedWorld(original, selected)
	if err != nil {
		return err
	}
	if !bytes.Equal(retained, current) {
		return errors.New("APK removal lost exact world ownership or changed unrelated dependency reasons")
	}
	return nil
}

func apkRemovalRetainedWorld(original []byte, selected apkRemovalNativeIdentity) ([]byte, error) {
	if !validNativeProductPackageName(selected.PackageName) || !validAPKRetentionChecksum(selected.APKChecksum) ||
		len(original) == 0 || len(original) > 1<<20 || bytes.IndexByte(original, 0) >= 0 {
		return nil, errors.New("APK removal world evidence is empty, oversized or malformed")
	}
	owned := []byte(selected.PackageName + "><" + selected.APKChecksum + "\n")
	var retained bytes.Buffer
	productLines := 0
	for _, line := range bytes.SplitAfter(original, []byte("\n")) {
		if apkRemovalProductWorldLine(line) {
			if !bytes.Equal(line, owned) {
				return nil, errors.New("APK removal cannot exclude an unproven product world constraint")
			}
			productLines++
			continue
		}
		retained.Write(line)
	}
	if productLines != 1 {
		return nil, errors.New("APK removal world does not contain exactly one proven product entry")
	}
	return retained.Bytes(), nil
}

// Classification only refuses ambiguity. Only the exact separately bound
// checksum-pinned line above may be excluded from retained world bytes.
func apkRemovalProductWorldLine(raw []byte) bool {
	line := strings.TrimLeft(string(bytes.TrimSuffix(raw, []byte("\n"))), " \t\r\v\f")
	line = strings.TrimPrefix(line, "!")
	for _, name := range nativeProductPackageNames {
		if !strings.HasPrefix(line, name) {
			continue
		}
		rest := line[len(name):]
		if rest == "" || rest[0] <= ' ' || strings.ContainsRune("@<>=~", rune(rest[0])) {
			return true
		}
	}
	return false
}
