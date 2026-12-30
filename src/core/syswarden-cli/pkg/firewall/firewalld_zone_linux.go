//go:build linux

package firewall

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// parseFirewalldPortInterfaces validates the API ingress scope independently of
// protected client ingress. Do not trim, deduplicate or infer interface names.
func parseFirewalldPortInterfaces(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		canonical, err := canonicalInterfaceName(part)
		if err != nil || canonical != part || len(part) > 15 {
			return nil, fmt.Errorf("invalid integrations.ha.firewalld_interfaces")
		}
		if _, duplicate := seen[part]; duplicate {
			return nil, fmt.Errorf("duplicate integrations.ha.firewalld_interfaces entry")
		}
		seen[part] = struct{}{}
	}
	return parts, nil
}

// A firewalld port permission applies to every interface in the selected
// zone and to sources bound to it. Pin both lists for this transaction, even when only
// one interface was needed to select the zone.
type firewalldZoneBinding struct {
	name          string
	interfaces    []string
	sources       []string
	defaultMarked bool
}

// Equivalent address spellings must not hide duplicate bindings. Keep the
// original tokens for exact reinspection and verified source updates.
func firewalldSourceKey(token string) string {
	// Source inventory includes administrator bindings outside the product
	// list grammar. Preserve the IPv6 family of mapped addresses.
	if address, err := netip.ParseAddr(token); err == nil && address.Zone() == "" {
		return netip.PrefixFrom(address, address.BitLen()).String()
	}
	if prefix, err := netip.ParsePrefix(token); err == nil {
		return prefix.Masked().String()
	}
	if address, err := net.ParseMAC(token); err == nil && len(address) == 6 {
		return address.String()
	}
	return token
}

// resolveFirewalldPortZone selects a zone only from explicit API interface
// bindings, or from the unique interface-bound zone when no scope was configured.
// Other zones are preserved regardless of their names or default annotation.
func resolveFirewalldPortZone(path string, selectedInterfaces []string) (firewalldZoneBinding, error) {
	output, err := runLinuxFirewallCommand(path, "--get-active-zones")
	if err != nil {
		return firewalldZoneBinding{}, fmt.Errorf("list active firewalld zones: %w: %s", err, strings.TrimSpace(string(output)))
	}
	interfaceZones := make(map[string][]string)
	interfaceBindings := make(map[string]string)
	sourceZones := make(map[string][]string)
	headers := make(map[string]bool)
	currentZone := ""
	defaultZone := ""
	for lineNumber, line := range strings.Split(string(output), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if currentZone == "" {
				return firewalldZoneBinding{}, fmt.Errorf("active firewalld zone detail at line %d has no zone header", lineNumber+1)
			}
			fields := strings.Fields(trimmed)
			switch fields[0] {
			case "sources:":
				// Retain the original tokens, including opaque ipset references.
				// None are used as command arguments or to choose a zone.
				sourceZones[currentZone] = append(sourceZones[currentZone], fields[1:]...)
			case "interfaces:":
				for _, name := range fields[1:] {
					canonical, err := canonicalInterfaceName(name)
					if err != nil {
						return firewalldZoneBinding{}, fmt.Errorf("invalid active firewalld interface: %w", err)
					}
					if previous, exists := interfaceBindings[canonical]; exists {
						return firewalldZoneBinding{}, fmt.Errorf("active firewalld interface %q has duplicate bindings in %q and %q", canonical, previous, currentZone)
					}
					interfaceBindings[canonical] = currentZone
					interfaceZones[currentZone] = append(interfaceZones[currentZone], canonical)
				}
			default:
				return firewalldZoneBinding{}, fmt.Errorf("unrecognized active firewalld zone detail at line %d", lineNumber+1)
			}
			continue
		}
		fields := strings.Fields(line)
		// firewalld 2.4 annotates the default zone in --get-active-zones.
		// This is display metadata, not authority to select a zone: an
		// interface binding and an unambiguous zone are still required.
		if len(fields) == 2 && fields[1] == "(default)" {
			// A second default in one response is an inconsistent snapshot.
			// Never infer a preferred zone from the order of its headers.
			if defaultZone != "" {
				return firewalldZoneBinding{}, fmt.Errorf("multiple default annotations in active firewalld zones")
			}
			defaultZone = fields[0]
			fields = fields[:1]
		}
		if len(fields) != 1 {
			return firewalldZoneBinding{}, fmt.Errorf("active firewalld zone line %d is malformed", lineNumber+1)
		}
		if err := validateFirewalldZone(fields[0]); err != nil {
			return firewalldZoneBinding{}, fmt.Errorf("active firewalld zone line %d: %w", lineNumber+1, err)
		}
		currentZone = fields[0]
		if headers[currentZone] {
			return firewalldZoneBinding{}, fmt.Errorf("duplicate active firewalld zone at line %d", lineNumber+1)
		}
		headers[currentZone] = true
	}
	binding := func(zone string) (firewalldZoneBinding, error) {
		names := interfaceZones[zone]
		sort.Strings(names)
		sources := sourceZones[zone]
		sort.Strings(sources)
		// A verified source mutation adds or removes one binding. Do not
		// pin an ambiguous baseline or collapse repeated observations.
		seen := make(map[string]bool, len(sources))
		for _, token := range sources {
			key := firewalldSourceKey(token)
			if seen[key] {
				return firewalldZoneBinding{}, fmt.Errorf("duplicate source binding in the selected firewalld zone")
			}
			seen[key] = true
		}
		// A repeated selected source may be moving between zones.
		// Ignore repetitions confined to unrelated zones.
		for other, bindings := range sourceZones {
			if other == zone || len(sources) == 0 {
				continue
			}
			for _, token := range bindings {
				if seen[firewalldSourceKey(token)] {
					return firewalldZoneBinding{}, fmt.Errorf("selected firewalld source binding spans multiple active zones")
				}
			}
		}
		return firewalldZoneBinding{name: zone, interfaces: names, sources: sources, defaultMarked: zone == defaultZone}, nil
	}
	if len(selectedInterfaces) > 0 {
		selectedZones := make(map[string]struct{})
		for _, name := range selectedInterfaces {
			canonical, err := canonicalInterfaceName(name)
			if err != nil {
				return firewalldZoneBinding{}, fmt.Errorf("invalid API firewalld interface: %w", err)
			}
			zone, exists := interfaceBindings[canonical]
			if !exists {
				return firewalldZoneBinding{}, fmt.Errorf("API interface %q has no active firewalld zone binding; preserve NetworkManager and firewalld assignments", canonical)
			}
			selectedZones[zone] = struct{}{}
		}
		if len(selectedZones) != 1 {
			return firewalldZoneBinding{}, fmt.Errorf("API interfaces span multiple firewalld zones; automatic compatibility port expansion is refused")
		}
		for zone := range selectedZones {
			return binding(zone)
		}
	}
	if len(interfaceZones) == 0 {
		return firewalldZoneBinding{}, fmt.Errorf("firewalld has no active interface-bound zone for the required compatibility port")
	}
	if len(interfaceZones) > 1 {
		names := make([]string, 0, len(interfaceZones))
		for zone := range interfaceZones {
			names = append(names, zone)
		}
		sort.Strings(names)
		return firewalldZoneBinding{}, fmt.Errorf("firewalld has multiple active interface-bound zones for the required compatibility port: %s; configure integrations.ha.firewalld_interfaces (legacy SYSWARDEN_HA_FIREWALLD_INTERFACES) to select API ingress interfaces in one existing zone; do not remove interface bindings", strings.Join(names, ", "))
	}
	for zone := range interfaceZones {
		return binding(zone)
	}
	return firewalldZoneBinding{}, fmt.Errorf("firewalld active zone resolution failed")
}

func (z *firewalldZoneBinding) observeSourceChange(rule linuxWrapperRule, added bool) {
	if rule.backend != "firewalld" || rule.kind != "source" || rule.zone != z.name {
		return
	}
	index, found := slices.BinarySearch(z.sources, rule.value)
	if added && !found {
		z.sources = slices.Insert(z.sources, index, rule.value)
	} else if !added && found {
		z.sources = slices.Delete(z.sources, index, index+1)
	}
}
