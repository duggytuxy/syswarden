//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

const unregisteredLauncherSchema = "syswarden-unregistered-launcher-retirement/v1"

// This is an explicit operator decision about two exact aliases. It does not
// infer product creation ownership, repair native registration or authorize
// removal of any shared parent. Original links must be retained privately.
type UnregisteredLauncherRetirementPlan struct {
	Schema         string                         `json:"schema"`
	Authority      string                         `json:"authority"`
	DatabaseSHA256 string                         `json:"database_sha256"`
	Payload        map[string]apkLauncherEvidence `json:"payload"`
	Parents        []apkTransitionHostEntry       `json:"parents"`
	Aliases        [2]apkTransitionHostEntry      `json:"aliases"`
}

type unregisteredLauncherObservation struct {
	ctx         context.Context
	host        string
	expected    map[string]string
	lock        *apkDatabaseLock
	aliases     *APKLauncherCustody
	payload     *pinnedServiceDirectory
	payloadPath string
	retained    bool
	plan        UnregisteredLauncherRetirementPlan
	closed      bool
}

func (o *unregisteredLauncherObservation) Close() error {
	if o == nil || o.closed {
		return nil
	}
	o.closed = true
	var result error
	if o.payload != nil {
		result = errors.Join(result, closeAPKExecutionDirectory(o.payload))
	}
	if o.aliases != nil {
		result = errors.Join(result, o.aliases.Close())
	}
	if o.lock != nil {
		result = errors.Join(result, o.lock.Close())
	}
	return result
}

// No historical native journal may be bypassed by claiming a standalone
// installation. Refuse other package-manager databases instead of guessing
// which manager owns this payload. The existing APK database lock is held
// throughout observation and any subsequent use of the original observation.
func openUnregisteredLauncherObservation(ctx context.Context, host string, expected map[string]string) (*unregisteredLauncherObservation, error) {
	return openUnregisteredLauncherObservationMode(ctx, host, expected, false)
}

func openUnregisteredLauncherObservationMode(ctx context.Context, host string, expected map[string]string, allowRetained bool) (_ *unregisteredLauncherObservation, result error) {
	if ctx == nil || len(expected) != 4 {
		return nil, errors.New("unregistered launcher recovery requires complete payload bindings")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o := &unregisteredLauncherObservation{ctx: ctx, host: host, expected: make(map[string]string, len(expected))}
	for name, digest := range expected {
		o.expected[name] = digest
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, o.Close())
		}
	}()
	var err error
	o.aliases, err = openAPKLauncherHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"opt", "etc", "var", "var/lib"} {
		if err := o.aliases.pinParent(name, false); err != nil {
			return nil, err
		}
	}
	o.lock, err = openAPKDatabaseLock(ctx, host, nil, true)
	if err != nil {
		return nil, err
	}
	o.payloadPath = "opt/syswarden"
	o.payload, err = openExistingPinnedServiceDirectory(filepath.Join(host, o.payloadPath))
	if errors.Is(err, os.ErrNotExist) && allowRetained {
		o.payloadPath, err = retainedUnregisteredPayloadPath(o)
		if err == nil {
			o.payload, err = openExistingPinnedServiceDirectory(filepath.Join(host, o.payloadPath))
			o.retained = err == nil
		}
	}
	if err != nil {
		return nil, err
	}
	o.plan, err = o.inspect()
	if err != nil {
		return nil, err
	}
	return o, o.Revalidate()
}

func stableLauncherParent(entry apkTransitionHostEntry) apkTransitionHostEntry {
	// Shared directory times and link counts do not confer authority. Preserve
	// exact ancestry identity, owner and permissions, as for native custody.
	id := entry.Identity
	entry.Identity = apkTransitionIdentity{Device: id.Device, Inode: id.Inode, Mode: id.Mode, UID: id.UID, GID: id.GID}
	return entry
}

func (o *unregisteredLauncherObservation) inspect() (UnregisteredLauncherRetirementPlan, error) {
	plan := UnregisteredLauncherRetirementPlan{Schema: unregisteredLauncherSchema,
		Authority: "operator-reviewed-alias-retention-without-creation-provenance"}
	if o == nil || o.closed || o.lock == nil || !o.lock.held || o.aliases == nil || o.payload == nil {
		return plan, errors.New("unregistered launcher observation is unavailable")
	}
	if err := errors.Join(o.ctx.Err(), o.lock.Revalidate(o.ctx), o.aliases.checkParents()); err != nil {
		return plan, err
	}
	for _, name := range []string{
		strings.TrimPrefix(apkLauncherLifecycleRoot, "/"),
		"var/backups/syswarden-apk-transitions-v1",
		"var/lib/dpkg", "var/lib/rpm", "usr/lib/sysimage/rpm",
	} {
		if _, err := o.aliases.anchor.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return plan, errors.Join(errors.New("native package history requires its original recovery path"), err)
		}
	}
	// An Alpine marker alone never authorizes removal. Its protected metadata
	// only narrows this observer to the existing APK database contract.
	marker, err := o.aliases.anchor.Lstat("etc/alpine-release")
	if err != nil || !marker.Mode().IsRegular() || marker.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(marker) {
		return plan, errors.New("unregistered launcher recovery requires a protected Alpine host marker")
	}
	database, err := captureAPKHookDatabase(o.ctx, o.host)
	if err != nil {
		return plan, err
	}
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return plan, err
	}
	for _, name := range []string{compatibilityNativePackageName, baseNativePackageName} {
		if _, present := records[name]; present {
			return plan, errors.New("registered product payload requires native package removal")
		}
	}
	for _, record := range records {
		for path := range record.entries {
			if path == "opt/syswarden" || strings.HasPrefix(path, "opt/syswarden/") ||
				path == apkLauncherPaths[0] || path == apkLauncherPaths[1] {
				return plan, errors.New("another native package registers a selected product path")
			}
		}
	}
	plan.DatabaseSHA256 = apkTransitionDigest(database)
	if o.retained {
		if _, err := o.aliases.anchor.Lstat("opt/syswarden"); !errors.Is(err, os.ErrNotExist) {
			return plan, errors.Join(errors.New("installed payload reappeared after standalone retirement"), err)
		}
	}
	if err := attestRetainedDirectoryParent(filepath.Join(o.host, o.payloadPath), o.payload, false); err != nil {
		return plan, err
	}
	snapshot, err := inspectBoundPayload(o.payload, o.expected, false)
	if err != nil {
		return plan, err
	}
	plan.Payload = make(map[string]apkLauncherEvidence, len(snapshot.files)+1)
	for name, original := range snapshot.files {
		info, err := o.payload.root.Lstat(name)
		identity, identityErr := exactRemovalArtifactIdentity(info)
		if err != nil || identityErr != nil || identity != original {
			return plan, errors.New("unregistered bound payload changed during inspection")
		}
		id, err := apkLauncherIdentity(info)
		if err != nil {
			return plan, err
		}
		entry := apkLauncherEvidence{Identity: id}
		if raw, present := snapshot.content[name]; present {
			entry.ContentSHA256 = string(raw)
			if !validSHA256(entry.ContentSHA256) {
				return plan, errors.New("unregistered payload digest is unavailable")
			}
		}
		plan.Payload[name] = entry
	}
	info, err := o.payload.root.Stat(".")
	identity, identityErr := exactRemovalArtifactIdentity(info)
	if err != nil || identityErr != nil || identity != snapshot.directory {
		return plan, errors.New("unregistered bound payload root changed")
	}
	id, err := apkLauncherIdentity(info)
	if err != nil {
		return plan, err
	}
	plan.Payload["."] = apkLauncherEvidence{Identity: id}
	entries, err := o.aliases.snapshot()
	if err != nil || len(entries) != 6 {
		return plan, errors.Join(errors.New("unregistered launcher ancestry is incomplete"), err)
	}
	for _, parent := range o.aliases.parents[:8] {
		plan.Parents = append(plan.Parents, stableLauncherParent(apkTransitionHostEntry{Path: parent.path, Identity: parent.identity}))
	}
	for index, entry := range entries[4:] {
		if entry.Path != apkLauncherPaths[index] || !entry.Absent &&
			(entry.Identity.Mode&syscall.S_IFMT != syscall.S_IFLNK || entry.LinkTarget != apkLauncherTargets[index]) {
			return plan, errors.New("unregistered launcher recovery refuses unrelated aliases or regular files")
		}
		plan.Aliases[index] = entry
	}
	return plan, errors.Join(o.ctx.Err(), o.lock.Revalidate(o.ctx), o.aliases.checkParents())
}

func (o *unregisteredLauncherObservation) Revalidate() error {
	current, err := o.inspect()
	if err != nil || !reflect.DeepEqual(current, o.plan) {
		return errors.Join(errors.New("unregistered launcher recovery inventory changed"), err)
	}
	return nil
}

// Final uninstall moves the original complete payload into its private archive
// before its last alias attestation. Reopen only the content/device/inode-bound
// name derived from the earlier review; never scan for a similar executable.
func retainedUnregisteredPayloadPath(o *unregisteredLauncherObservation) (_ string, result error) {
	store, err := openUnregisteredLauncherStore(o, false)
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(store)) }()
	pointer, err := readAPKTransitionBytes(store, "current", 65)
	if err != nil || len(pointer) != 65 || pointer[64] != '\n' || !validSHA256(string(pointer[:64])) {
		return "", errors.Join(errors.New("retained standalone payload has no original launcher review"), err)
	}
	digest := string(pointer[:64])
	if err := o.aliases.pinParent(unregisteredLauncherRoot+"/"+digest, true); err != nil {
		return "", err
	}
	saved, err := openExistingPinnedServiceDirectory(filepath.Join(o.host, unregisteredLauncherRoot, digest))
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(saved)) }()
	plan, _, err := readUnregisteredLauncherPlan(saved, digest)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(o.expected))
	for name := range o.expected {
		names = append(names, name)
	}
	slices.Sort(names)
	hash := sha256.New()
	for _, name := range names {
		if plan.Payload[name].ContentSHA256 != o.expected[name] {
			return "", errors.New("retained payload differs from compiled binding")
		}
		_, _ = fmt.Fprintf(hash, "%s\x00%s\n", name, o.expected[name])
	}
	if descriptor, present := plan.Payload["activation-contract-v1.json"]; present {
		if !validSHA256(descriptor.ContentSHA256) {
			return "", errors.New("retained descriptor digest is invalid")
		}
		_, _ = fmt.Fprintf(hash, "activation-contract-v1.json\x00%s\n", descriptor.ContentSHA256)
	}
	const parent = "var/backups/syswarden-retired-v1"
	if err := o.aliases.pinParent(parent, true); err != nil {
		return "", err
	}
	original := plan.Payload["."].Identity
	return fmt.Sprintf("%s/standalone-payload-%x-%x-%x", parent, hash.Sum(nil), original.Device, original.Inode), nil
}
