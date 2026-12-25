//go:build linux

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"runtime"
	"time"
	"unicode/utf8"

	"syswarden-cli/config"
)

const (
	enforcementTimeout   = 2500 * time.Millisecond
	enforcementReadLimit = 1 << 20
	enforcementUnknown   = "unknown"
)

var errEnforcementUnavailable = errors.New("current nftables enforcement could not be established")

// ObserveEnforcement checks the dual-stack dynamic ban structure in this
// network namespace. A match is neither a packet verdict nor ownership proof.
// No earlier sample is reused and no diagnostic output crosses this boundary.
func ObserveEnforcement(ctx context.Context) (generation uint32, input, ingress string, err error) {
	sample, err := ObserveFirewallStructure(ctx)
	return sample.Generation, sample.Input, sample.Ingress, err
}

// FirewallStructure keeps forward routing separate from local dynamic bans.
// A matched structure makes no assertion about packet outcomes or ownership.
type FirewallStructure struct {
	Generation              uint32
	Input, Ingress, Forward string
	Declared                string // Optional local audit only. Excluded from portable receipts.
}

// ObserveFirewallStructure examines all three chains from one bounded read.
// A failed lock or generation check invalidates the entire observation.
func ObserveFirewallStructure(ctx context.Context) (FirewallStructure, error) {
	return observeFirewallStructureWith(ctx, nftRuntimeLockPath, newEnforcementRunner, readNFTListGeneration)
}

// ObserveConfiguredFirewallStructure compares declared rules in the same read
// as the dynamic firewall paths. A changed policy source invalidates the sample.
func ObserveConfiguredFirewallStructure(ctx context.Context) (FirewallStructure, error) {
	return observeConfiguredFirewallStructureWith(ctx, config.GlobalConfig, func(expected *operatorPolicyVerification) (FirewallStructure, error) {
		return observePolicyStructureWith(ctx, nftRuntimeLockPath, newEnforcementRunner, readNFTListGeneration, expected)
	})
}

func observeConfiguredFirewallStructureWith(ctx context.Context, c *config.Config, read func(*operatorPolicyVerification) (FirewallStructure, error)) (FirewallStructure, error) {
	if c == nil {
		return read(nil)
	}
	// Check the retained mode before deciding whether to skip declared
	// comparison. Switching a loaded policy to host must not bypass it.
	if config.ReattestOperatorPolicySource(c) != nil || config.ValidateDeclaredPolicy(c.FirewallPolicyMode, c.OperatorPolicy) != nil {
		return FirewallStructure{}, errEnforcementUnavailable
	}
	var expected *operatorPolicyVerification
	if c.FirewallPolicyMode == config.DeclaredPolicyMode {
		compiled, err := compileOperatorPolicy(c.OperatorPolicy.Rules)
		if err != nil {
			return FirewallStructure{}, errEnforcementUnavailable
		}
		plan := compiled.verificationPlan()
		expected = &plan
	}
	sample, err := read(expected)
	if err != nil && expected == nil {
		return sample, err
	}
	if err != nil || config.ReattestOperatorPolicySource(c) != nil || enforcementExpired(ctx) {
		return FirewallStructure{}, errEnforcementUnavailable
	}
	return sample, nil
}

func newEnforcementRunner(path string) (nftCommandRunner, error) {
	runner, err := newExecNFTCommandRunnerAt(path)
	pinned, ok := runner.(execNFTCommandRunner)
	if err != nil || !ok {
		return nil, errEnforcementUnavailable
	}
	pinned.outputLimit = enforcementReadLimit
	return pinned, nil
}

// A deadline can pass before the timer delivers cancellation. The caller
// can also be cancelled before the derived context observes that signal.
func enforcementExpired(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return true
	}
	deadline, bounded := ctx.Deadline()
	return bounded && time.Until(deadline) <= 0
}

func observeFirewallStructureWith(parent context.Context, lockPath string, factory func(string) (nftCommandRunner, error), witness func(context.Context) (*nftListReadback, error)) (FirewallStructure, error) {
	return observePolicyStructureWith(parent, lockPath, factory, witness, nil)
}

func observePolicyStructureWith(parent context.Context, lockPath string, factory func(string) (nftCommandRunner, error), witness func(context.Context) (*nftListReadback, error), expected *operatorPolicyVerification) (FirewallStructure, error) {
	unavailable := func() (FirewallStructure, error) {
		return FirewallStructure{Input: enforcementUnknown, Ingress: enforcementUnknown, Forward: enforcementUnknown}, errEnforcementUnavailable
	}
	if enforcementExpired(parent) || factory == nil || witness == nil {
		return unavailable()
	}
	ctx, cancel := context.WithTimeout(parent, enforcementTimeout)
	defer cancel()
	expired := func() bool { return parent.Err() != nil || enforcementExpired(ctx) }

	lock, err := openEnforcementLock(lockPath)
	if err != nil {
		return unavailable()
	}
	defer lock.close()
	if expired() {
		return unavailable()
	}
	runner, err := factory("/usr/sbin/nft")
	if err != nil || runner == nil || expired() {
		return unavailable()
	}

	// Keep both generation queries and all child launches in one namespace.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := witness(ctx)
	if err != nil || before == nil || before.Generation == 0 || before.Epoch.BootID == "" || before.Epoch.Inode == 0 || expired() {
		return unavailable()
	}
	captured := *before
	inventory, err := readEnforcementInventory(ctx, runner)
	if err != nil || expired() {
		return unavailable()
	}
	input, err := inventory.layer(ctx, runner, nftTableTarget{"inet", "syswarden"}, "stateful_protect")
	if err != nil || expired() {
		return unavailable()
	}
	ingress, err := inventory.layer(ctx, runner, nftTableTarget{"netdev", "syswarden_hw_drop"}, "ingress_frontline")
	if err != nil || expired() {
		return unavailable()
	}
	// The writer uses the same explicit protected interfaces for both
	// scoped strict allow rules and ingress. Compare only observed names.
	// A missing ingress path or an unscoped profile offers no comparison.
	if input.forward == "matched" && input.devices != nil && ingress.devices != nil &&
		!maps.Equal(input.devices, ingress.devices) {
		input.forward = "mismatch"
	}
	declared := input.declaredStatus(expected)
	after, err := witness(ctx)
	if err != nil || after == nil || *after != captured || !lock.valid() || expired() {
		return unavailable()
	}
	return FirewallStructure{Generation: captured.Generation, Input: input.path, Ingress: ingress.path, Forward: input.forward, Declared: declared}, nil
}

func readEnforcement(ctx context.Context, runner nftCommandRunner, args ...string) ([]byte, error) {
	if enforcementExpired(ctx) {
		return nil, errEnforcementUnavailable
	}
	data, err := runner.Run(ctx, nil, args...)
	if err != nil || enforcementExpired(ctx) || len(data) == 0 || len(data) > enforcementReadLimit || !utf8.Valid(data) {
		return nil, errEnforcementUnavailable
	}
	return data, nil
}

// A generation identifies the kernel state, not the userspace reader.
// Check the complete reported reader identity across all JSON calls.
type enforcementReader struct {
	version, release string
}

type enforcementInventory struct {
	reader enforcementReader
	tables map[nftTableTarget]map[string]any
}

func enforcementEntries(raw []byte) (enforcementReader, []any, error) {
	// This decoder also rejects duplicate keys, trailing input and excessive nesting.
	doc, err := decodeLegacyFail2banNFTJSON(raw)
	entries, ok := doc["nftables"].([]any)
	if err != nil || !ok || len(entries) < 1 || len(entries) > 4096 {
		return enforcementReader{}, nil, errEnforcementUnavailable
	}
	first, _ := entries[0].(map[string]any)
	meta, _ := first["metainfo"].(map[string]any)
	version, _ := meta["version"].(string)
	release, _ := meta["release_name"].(string)
	if len(first) != 1 || len(meta) != 3 || version == "" || len(version) > 256 || release == "" ||
		len(release) > 256 || meta["json_schema_version"] != json.Number("1") {
		return enforcementReader{}, nil, errEnforcementUnavailable
	}
	return enforcementReader{version, release}, entries[1:], nil
}

func readEnforcementInventory(ctx context.Context, runner nftCommandRunner) (enforcementInventory, error) {
	var result enforcementInventory
	raw, err := readEnforcement(ctx, runner, "-j", "list", "tables")
	if err != nil {
		return result, err
	}
	reader, entries, err := enforcementEntries(raw)
	if err != nil {
		return result, err
	}
	result.reader = reader
	result.tables = make(map[nftTableTarget]map[string]any)
	type tableIdentity struct {
		family string
		handle json.Number
	}
	seen := make(map[tableIdentity]bool)
	for _, entry := range entries {
		wrapper, _ := entry.(map[string]any)
		table, _ := wrapper["table"].(map[string]any)
		family, _ := table["family"].(string)
		name, _ := table["name"].(string)
		switch family {
		case "ip", "ip6", "inet", "arp", "bridge", "netdev":
		default:
			return result, errEnforcementUnavailable
		}
		target := nftTableTarget{family, name}
		if len(wrapper) != 1 || name == "" || len(name) > 255 || !legacyFail2banNFTHandle(table) || result.tables[target] != nil {
			return result, errEnforcementUnavailable
		}
		handle, _ := table["handle"].(json.Number)
		id := tableIdentity{family, handle}
		if seen[id] {
			return result, errEnforcementUnavailable
		}
		seen[id] = true
		result.tables[target] = table
	}
	return result, nil
}

type enforcementLayer struct {
	path, forward string
	inet          []byte
	devices       map[string]bool
}

func (inventory enforcementInventory) layer(ctx context.Context, runner nftCommandRunner, target nftTableTarget, chain string) (enforcementLayer, error) {
	listed, present := inventory.tables[target]
	if !present {
		return enforcementLayer{path: "missing", forward: "missing"}, nil
	}
	raw, err := readEnforcement(ctx, runner, "-jt", "list", "table", target.family, target.name)
	if err != nil {
		return enforcementLayer{}, err
	}
	if inventory.reader.version == "1.0.9" {
		raw, err = bindNFT109Table(raw, target, func() ([]byte, error) {
			return readEnforcement(ctx, runner, "-ta", "list", "table", target.family, target.name)
		})
		if err != nil {
			return enforcementLayer{}, errEnforcementUnavailable
		}
	}
	reader, entries, err := enforcementEntries(raw)
	if err != nil || reader != inventory.reader || len(entries) == 0 {
		return enforcementLayer{}, errEnforcementUnavailable
	}
	wrapper, _ := entries[0].(map[string]any)
	table, _ := wrapper["table"].(map[string]any)
	if len(wrapper) != 1 || table["family"] != target.family || table["name"] != target.name || table["handle"] != listed["handle"] {
		return enforcementLayer{}, errEnforcementUnavailable
	}
	topology, err := parseEnforcementTopology(target, entries[1:])
	if err != nil {
		return enforcementLayer{}, err
	}
	// No unexamined table flags (in particular dormant) or chain attributes.
	matched, err := topology.matches(target.family, chain, raw)
	if err != nil {
		return enforcementLayer{}, err
	}
	if len(listed) != 3 || len(table) != 3 {
		return enforcementLayer{path: "mismatch", forward: "mismatch"}, nil
	}
	layer := enforcementLayer{path: "mismatch"}
	if matched {
		layer.path = "matched"
	}
	if target.family == "inet" {
		layer.inet = raw
		layer.forward, layer.devices = topology.forwardStatus()
	} else if matched {
		layer.devices = enforcementDevices(topology.chains[chain]["dev"])
	}
	return layer, nil
}

func (layer enforcementLayer) declaredStatus(expected *operatorPolicyVerification) string {
	if expected == nil {
		return ""
	}
	if layer.path != "matched" {
		return layer.path
	}
	document, err := decodeNFTJSON(layer.inet)
	if err != nil {
		return enforcementUnknown
	}
	if verifyOperatorPolicyNFTState(document, *expected) != nil {
		return "mismatch"
	}
	return "matched"
}
