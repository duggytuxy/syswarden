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
	otherSources  map[firewalldPeerSource]int
}

type firewalldPeerSource struct {
	zone, token string
}

// Restrict comparisons to numeric bindings. Neither names nor IP set
// references establish the membership of a source network.
func firewalldSourcePrefix(token string) netip.Prefix {
	if address, err := netip.ParseAddr(token); err == nil && address.Zone() == "" {
		return netip.PrefixFrom(address, address.BitLen())
	}
	prefix, _ := netip.ParsePrefix(token)
	return prefix.Masked()
}

// A peer zone can gain or lose an overlapping source while the selected
// bindings stay unchanged. Include pending LAN permissions even if the
// API zone itself has no sources. Do not infer zone priority.
func (z firewalldZoneBinding) changedOverlap(live firewalldZoneBinding, desired map[string]linuxWrapperRule) bool {
	if len(z.sources) == 0 && len(desired) == 0 {
		return false
	}
	type network struct {
		prefix   netip.Prefix
		selected bool
	}
	var ranges []network
	changes := func(before, after map[firewalldPeerSource]int) {
		for source, count := range before {
			if count > after[source] {
				if prefix := firewalldSourcePrefix(source.token); prefix.IsValid() {
					ranges = append(ranges, network{prefix, false})
				}
			}
		}
	}
	changes(z.otherSources, live.otherSources)
	changes(live.otherSources, z.otherSources)
	if len(ranges) == 0 {
		return false
	}
	for _, token := range z.sources {
		if prefix := firewalldSourcePrefix(token); prefix.IsValid() {
			ranges = append(ranges, network{prefix, true})
		}
	}
	for _, rule := range desired {
		if rule.backend == "firewalld" && rule.kind == "source" && rule.zone == firewalldSourceZone {
			if prefix := firewalldSourcePrefix(rule.value); prefix.IsValid() {
				ranges = append(ranges, network{prefix, true})
			}
		}
	}
	// Masked prefixes are disjoint or nested. Sort containing prefixes
	// first so each comparison needs only the current outermost range.
	slices.SortFunc(ranges, func(a, b network) int {
		if order := a.prefix.Addr().Compare(b.prefix.Addr()); order != 0 {
			return order
		}
		return a.prefix.Bits() - b.prefix.Bits()
	})
	outer := ranges[0]
	for _, next := range ranges[1:] {
		if !outer.prefix.Overlaps(next.prefix) {
			outer = next
		} else if outer.selected != next.selected {
			return true
		}
	}
	return false
}

// Equivalent address spellings must not hide duplicate bindings. Keep the
// original tokens for exact reinspection and verified source updates.
func firewalldSourceKey(token string) string {
	// Source inventory includes administrator bindings outside the product
	// list grammar. Preserve the IPv6 family of mapped addresses.
	if prefix := firewalldSourcePrefix(token); prefix.IsValid() {
		return prefix.String()
	}
	if address, err := net.ParseMAC(token); err == nil && len(address) == 6 {
		return address.String()
	}
	return token
}

// A planned LAN permission must not claim a source already bound to
// another zone. Compare the entire active inventory, including peers of
// the API zone. A new source need not overlap any current API binding.
func (z firewalldZoneBinding) conflictsWithTrustedSources(desired map[string]linuxWrapperRule) bool {
	wanted := make(map[string]bool)
	for _, rule := range desired {
		if rule.backend == "firewalld" && rule.kind == "source" && rule.zone == firewalldSourceZone {
			wanted[firewalldSourceKey(rule.value)] = true
		}
	}
	if len(wanted) == 0 {
		return false
	}
	if z.name != firewalldSourceZone {
		for _, token := range z.sources {
			if wanted[firewalldSourceKey(token)] {
				return true
			}
		}
	}
	for peer, count := range z.otherSources {
		if count > 0 && peer.zone != firewalldSourceZone && wanted[firewalldSourceKey(peer.token)] {
			return true
		}
	}
	return false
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
		peers := make(map[firewalldPeerSource]int)
		for other, bindings := range sourceZones {
			if other == zone {
				continue
			}
			for _, token := range bindings {
				peers[firewalldPeerSource{other, token}]++
				if seen[firewalldSourceKey(token)] {
					return firewalldZoneBinding{}, fmt.Errorf("selected firewalld source binding spans multiple active zones")
				}
			}
		}
		return firewalldZoneBinding{name: zone, interfaces: names, sources: sources, defaultMarked: zone == defaultZone, otherSources: peers}, nil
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
	if rule.backend != "firewalld" || rule.kind != "source" || z.name == "" {
		return
	}
	if rule.zone != z.name {
		peer := firewalldPeerSource{rule.zone, rule.value}
		if added {
			z.otherSources[peer]++
		} else if z.otherSources[peer] > 0 {
			z.otherSources[peer]--
		}
		return
	}
	index, found := slices.BinarySearch(z.sources, rule.value)
	if added && !found {
		z.sources = slices.Insert(z.sources, index, rule.value)
	} else if !added && found {
		z.sources = slices.Delete(z.sources, index, index+1)
	}
}
