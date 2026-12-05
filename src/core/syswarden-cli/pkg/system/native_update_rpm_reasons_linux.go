//go:build linux

package system

import (
	"errors"
	"sort"
	"strings"
)

// DNF can retain multiple versions or architectures of the same package name.
// Bind every installed instance, retaining epoch and reason as observed. Only
// the selected product's already-verified version may change during this update.
func nativeUpdateRPMReasons(raw []byte, database []string, selected, expected string) ([]byte, error) {
	rows, err := nativeUpdateStableLines(raw)
	if err != nil {
		return nil, err
	}
	registered := make(map[string]bool, len(database))
	for _, row := range database {
		fields := strings.Split(row, "\t")
		if len(fields) != 4 || fields[1] != "installed" {
			return nil, errors.New("RPM reason witness has an invalid database inventory")
		}
		// RPM public keys are database trust entries, not DNF-managed package
		// instances. They remain bound by the independent whole RPM inventory.
		if fields[0] == "gpg-pubkey" {
			continue
		}
		key := fields[0] + "\t" + fields[2] + "\t" + fields[3]
		if registered[key] {
			return nil, errors.New("RPM package instance is ambiguous")
		}
		registered[key] = true
	}
	observed := make(map[string]bool, len(rows))
	normalized := make([]string, 0, len(rows))
	selectedCount := 0
	for _, row := range rows {
		fields := strings.Split(row, "\t")
		if len(fields) != 6 {
			return nil, errors.New("DNF reason witness is malformed")
		}
		for _, field := range fields {
			if field == "" || len(field) > 512 || strings.Trim(field, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.+-~^():") != "" {
				return nil, errors.New("DNF package identity or reason is unsupported")
			}
		}
		key := fields[0] + "\t" + fields[2] + "-" + fields[3] + "\t" + fields[4]
		if !registered[key] || observed[key] {
			return nil, errors.New("DNF reasons do not uniquely cover the installed RPM inventory")
		}
		observed[key] = true
		if fields[0] == selected {
			selectedCount++
			if fields[2]+"-"+fields[3] != expected || fields[4] != "x86_64" || fields[1] != "0" {
				return nil, errors.New("selected DNF reason differs from the authenticated package identity")
			}
			fields[2], fields[3] = "selected-version", "selected-release"
		}
		normalized = append(normalized, strings.Join(fields, "\t"))
	}
	if selectedCount != 1 || len(observed) != len(registered) {
		return nil, errors.New("DNF reason witness omits an installed package")
	}
	sort.Strings(normalized)
	return []byte(strings.Join(normalized, "\n") + "\n"), nil
}
