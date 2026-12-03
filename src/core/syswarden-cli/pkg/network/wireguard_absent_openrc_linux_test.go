//go:build linux

package network

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestAbsentOpenRCWireGuardUsesKernelWithoutOptionalTools(t *testing.T) {
	queries, kernel, links := 0, 0, 0
	result, err := inspectAbsentOpenRCWireGuardServiceStateUsing(func(command string, args ...string) ([]byte, error) {
		if command != "rc-update" || strings.Join(args, " ") != "show" {
			t.Fatalf("unexpected optional dependency: %s %v", command, args)
		}
		queries++
		return []byte("cronie | default\nwg-administrator | default\n"), nil
	}, func() ([]net.Interface, error) {
		kernel++
		return []net.Interface{{Name: "lo"}, {Name: "wg-administrator"}}, nil
	}, func() error { links++; return nil })
	if err != nil || result != (wireGuardServiceState{Alpine: true}) || queries != 2 || kernel != 2 || links != 3 {
		t.Fatalf("state=%#v error=%v observations=%d/%d/%d", result, err, queries, kernel, links)
	}
}

func TestAbsentOpenRCWireGuardRejectsUncertainAndChangingRuntime(t *testing.T) {
	for _, failure := range []string{"link-error", "link-returned", "manager-error", "enabled", "enablement-returned", "kernel-error", "interface-present", "interface-returned", "empty-kernel-inventory"} {
		t.Run(failure, func(t *testing.T) {
			links, queries, kernel := 0, 0, 0
			result, err := inspectAbsentOpenRCWireGuardServiceStateUsing(func(string, ...string) ([]byte, error) {
				queries++
				if failure == "manager-error" {
					return nil, errors.New("manager unavailable")
				}
				if failure == "enabled" || failure == "enablement-returned" && queries == 2 {
					return []byte("wg-quick.wg-syswarden | default\n"), nil
				}
				return []byte("cronie | default\n"), nil
			}, func() ([]net.Interface, error) {
				kernel++
				if failure == "kernel-error" {
					return nil, errors.New("kernel interface inventory unavailable")
				}
				if failure == "empty-kernel-inventory" {
					return nil, nil
				}
				if failure == "interface-present" || failure == "interface-returned" && kernel == 2 {
					return []net.Interface{{Name: "wg-syswarden"}}, nil
				}
				return []net.Interface{{Name: "lo"}}, nil
			}, func() error {
				links++
				if failure == "link-error" || failure == "link-returned" && links == 3 {
					return errors.New("service link is not absent")
				}
				return nil
			})
			if err == nil || result != (wireGuardServiceState{}) {
				t.Fatalf("uncertain runtime accepted: %#v %v", result, err)
			}
		})
	}
}

func TestAbsentOpenRCWireGuardRejectsMissingInspectors(t *testing.T) {
	output := func(string, ...string) ([]byte, error) { return nil, nil }
	interfaces := func() ([]net.Interface, error) { return []net.Interface{{Name: "lo"}}, nil }
	absent := func() error { return nil }
	for _, test := range []struct {
		output     wireGuardServiceOutputRunner
		interfaces func() ([]net.Interface, error)
		absent     func() error
	}{
		{nil, interfaces, absent}, {output, nil, absent}, {output, interfaces, nil},
	} {
		if _, err := inspectAbsentOpenRCWireGuardServiceStateUsing(test.output, test.interfaces, test.absent); err == nil {
			t.Fatal("missing observer accepted")
		}
	}
}
