//go:build linux

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unicode/utf8"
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
	return observeEnforcementWith(ctx, nftRuntimeLockPath, newEnforcementRunner, readNFTListGeneration)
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

func observeEnforcementWith(ctx context.Context, lockPath string, factory func(string) (nftCommandRunner, error), witness func(context.Context) (*nftListReadback, error)) (uint32, string, string, error) {
	unavailable := func() (uint32, string, string, error) {
		return 0, enforcementUnknown, enforcementUnknown, errEnforcementUnavailable
	}
	if ctx == nil || ctx.Err() != nil || factory == nil || witness == nil {
		return unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, enforcementTimeout)
	defer cancel()

	lock, err := openEnforcementLock(lockPath)
	if err != nil {
		return unavailable()
	}
	defer closeNFTReloadLock(lock)
	runner, err := factory("/usr/sbin/nft")
	if err != nil || runner == nil || ctx.Err() != nil {
		return unavailable()
	}

	// Keep both generation queries and all child launches in one namespace.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := witness(ctx)
	if err != nil || before == nil || before.Generation == 0 || before.Epoch.BootID == "" || before.Epoch.Inode == 0 {
		return unavailable()
	}
	captured := *before
	inventory, err := readEnforcementInventory(ctx, runner)
	if err != nil {
		return unavailable()
	}
	input, err := inventory.layer(ctx, runner, nftTableTarget{"inet", "syswarden"}, "stateful_protect")
	if err != nil {
		return unavailable()
	}
	ingress, err := inventory.layer(ctx, runner, nftTableTarget{"netdev", "syswarden_hw_drop"}, "ingress_frontline")
	if err != nil {
		return unavailable()
	}
	after, err := witness(ctx)
	if err != nil || after == nil || *after != captured || !sameEnforcementLock(lock) || ctx.Err() != nil {
		return unavailable()
	}
	return captured.Generation, input, ingress, nil
}

// The writer's lock constructor creates and chmods its file. Readers require
// the existing private single-link inode and never wait for an active writer.
func openEnforcementLock(path string) (*os.File, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 {
		return nil, errEnforcementUnavailable
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || int64(owner.Uid) != int64(os.Geteuid()) {
		return nil, errEnforcementUnavailable
	}
	prior, err := os.Lstat(path)
	if err != nil || prior.Mode() != 0600 {
		return nil, errEnforcementUnavailable
	}
	lock, err := openRootedNFTFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errEnforcementUnavailable
	}
	current, err := lock.Stat()
	if err != nil || !os.SameFile(prior, current) || !current.Mode().IsRegular() ||
		syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil || !sameEnforcementLock(lock) {
		_ = lock.Close()
		return nil, errEnforcementUnavailable
	}
	return lock, nil
}

func sameEnforcementLock(lock *os.File) bool {
	info, err := lock.Stat()
	if err != nil || info.Mode() != 0600 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Geteuid()) {
		return false
	}
	path, err := os.Lstat(lock.Name())
	return err == nil && os.SameFile(info, path)
}

func readEnforcement(ctx context.Context, runner nftCommandRunner, args ...string) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, errEnforcementUnavailable
	}
	data, err := runner.Run(ctx, nil, args...)
	if err != nil || ctx.Err() != nil || len(data) == 0 || len(data) > enforcementReadLimit || !utf8.Valid(data) {
		return nil, errEnforcementUnavailable
	}
	return data, nil
}

type enforcementInventory struct {
	version string
	tables  map[nftTableTarget]map[string]any
}

func enforcementEntries(raw []byte) (string, []any, error) {
	// This decoder also rejects duplicate keys, trailing input and excessive nesting.
	doc, err := decodeLegacyFail2banNFTJSON(raw)
	entries, ok := doc["nftables"].([]any)
	if err != nil || !ok || len(entries) < 1 || len(entries) > 4096 {
		return "", nil, errEnforcementUnavailable
	}
	first, _ := entries[0].(map[string]any)
	meta, _ := first["metainfo"].(map[string]any)
	version, _ := meta["version"].(string)
	release, _ := meta["release_name"].(string)
	if len(first) != 1 || len(meta) != 3 || version == "" || len(version) > 256 || release == "" ||
		len(release) > 256 || meta["json_schema_version"] != json.Number("1") {
		return "", nil, errEnforcementUnavailable
	}
	return version, entries[1:], nil
}

func readEnforcementInventory(ctx context.Context, runner nftCommandRunner) (enforcementInventory, error) {
	var result enforcementInventory
	raw, err := readEnforcement(ctx, runner, "-j", "list", "tables")
	if err != nil {
		return result, err
	}
	version, entries, err := enforcementEntries(raw)
	if err != nil {
		return result, err
	}
	result.version = version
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

func (inventory enforcementInventory) layer(ctx context.Context, runner nftCommandRunner, target nftTableTarget, chain string) (string, error) {
	listed, present := inventory.tables[target]
	if !present {
		return "missing", nil
	}
	raw, err := readEnforcement(ctx, runner, "-jt", "list", "table", target.family, target.name)
	if err != nil {
		return enforcementUnknown, err
	}
	if inventory.version == "1.0.9" {
		raw, err = bindNFT109Table(raw, target, func() ([]byte, error) {
			return readEnforcement(ctx, runner, "-ta", "list", "table", target.family, target.name)
		})
		if err != nil {
			return enforcementUnknown, errEnforcementUnavailable
		}
	}
	version, entries, err := enforcementEntries(raw)
	if err != nil || version != inventory.version || len(entries) == 0 {
		return enforcementUnknown, errEnforcementUnavailable
	}
	wrapper, _ := entries[0].(map[string]any)
	table, _ := wrapper["table"].(map[string]any)
	if len(wrapper) != 1 || table["family"] != target.family || table["name"] != target.name || table["handle"] != listed["handle"] {
		return enforcementUnknown, errEnforcementUnavailable
	}
	topology, err := parseEnforcementTopology(target, entries[1:])
	if err != nil {
		return enforcementUnknown, err
	}
	// No unexamined table flags (in particular dormant) or chain attributes.
	matched, err := topology.matches(target.family, chain, raw)
	if err != nil {
		return enforcementUnknown, err
	}
	if len(listed) != 3 || len(table) != 3 || !matched {
		return "mismatch", nil
	}
	return "matched", nil
}
