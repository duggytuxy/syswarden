//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalHostRestorePlan struct {
	Schema         string                     `json:"schema"`
	OriginalSHA256 string                     `json:"original_sha256"`
	HostSHA256     string                     `json:"host_sha256"`
	Files          []string                   `json:"missing_files"`
	Directories    []string                   `json:"missing_directories,omitempty"`
	Links          []string                   `json:"missing_links,omitempty"`
	RunlevelLinks  []string                   `json:"missing_runlevel_links,omitempty"`
	ServiceEffects *apkRemovalRunlevelEffects `json:"service_effects,omitempty"`
}
type apkRemovalHostRestoreFile struct {
	Schema     string                `json:"schema"`
	PlanSHA256 string                `json:"plan_sha256"`
	Path       string                `json:"path"`
	Identity   apkTransitionIdentity `json:"identity"`
}

// This internal publisher restores absent regular files, bounded directories
// and closed configuration links. A separate opt-in also restores exactly
// reviewed original dormant runlevel links. Its coordinator
// must retain complete consumer/family exclusion through checkConsumers, in
// addition to the original-role recovery lease. There is deliberately no public
// apply command until that whole-operation coordinator is integrated.
// No service is started, no kernel rule is loaded, and no debt is cleared.
type apkRemovalHostRestorer struct {
	publish           func(int, string, int, string, uint) error
	journal           *apkRemovalKeeperJournal
	host              string
	original          *apkRemovalHostEvidence
	entries           map[string]apkRemovalHostEntry
	lease             *apkRemovalKeeperRecoveryLease
	checkConsumers    func(context.Context) error
	keys              map[string]ed25519.PublicKey
	dormant           *apkRemovalDormantServices
	checkServices     func(context.Context) error
	closed, failed    bool
	attempt           *pinnedServiceDirectory
	plan              apkRemovalHostRestorePlan
	planRaw           []byte
	prepared, applied map[string]apkRemovalHostRestoreFile
}

func openAPKRemovalHostRestorer(ctx context.Context, j *apkRemovalKeeperJournal, host string, lease *apkRemovalKeeperRecoveryLease, keys map[string]ed25519.PublicKey, checkConsumers func(context.Context) error) (_ *apkRemovalHostRestorer, result error) {
	return openAPKRemovalHostRestorerWithServiceScope(ctx, j, host, lease, keys, checkConsumers, nil)
}

func openAPKRemovalHostRestorerWithServiceScope(ctx context.Context, j *apkRemovalKeeperJournal, host string, lease *apkRemovalKeeperRecoveryLease, keys map[string]ed25519.PublicKey, checkConsumers, checkServices func(context.Context) error) (_ *apkRemovalHostRestorer, result error) {
	if ctx == nil || j == nil || lease == nil || checkConsumers == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return nil, errors.New("APK host restoration lacks independent recovery custody")
	}
	r := &apkRemovalHostRestorer{publish: unix.Renameat2, journal: j, host: host, lease: lease, keys: keys, checkConsumers: checkConsumers, checkServices: checkServices, entries: map[string]apkRemovalHostEntry{}, prepared: map[string]apkRemovalHostRestoreFile{}, applied: map[string]apkRemovalHostRestoreFile{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, r.Close())
		}
	}()
	if !apkRemovalKeeperReleaseSchema(j.record.Schema) {
		return nil, errors.New("APK host restoration requires independently authenticated original runtime")
	}
	if err := j.authenticateRelease(ctx, keys); err != nil {
		return nil, err
	}
	var err error
	r.original, err = j.readHostEvidence()
	if err != nil {
		return nil, err
	}
	if r.original.Schema != apkRemovalHostAttributesSchema {
		return nil, errors.New("APK original evidence does not account for extended attributes")
	}
	for _, e := range r.original.Entries {
		r.entries[e.Path] = e
	}
	if checkServices != nil {
		r.dormant, err = j.readDormantServices()
		if err != nil {
			return nil, err
		}
	}
	if err = r.check(ctx); err != nil {
		return nil, err
	}
	name := j.digest + "-host-restoration"
	if _, err = j.parent.root.Lstat(name); err == nil {
		r.attempt, err = openExistingPinnedServiceDirectory(filepath.Join(filepath.Dir(j.path), name))
		if err != nil {
			return nil, err
		}
		if err = unix.Flock(r.attempt.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return nil, err
		}
		if err = r.checkAttempt(); err != nil {
			return nil, err
		}
		r.planRaw, err = readAPKTransitionBytes(r.attempt, "plan.json", 64<<10)
		if err != nil {
			return nil, err
		}
		if err = decodeAPKTransitionJSON(r.planRaw, &r.plan); err != nil {
			return nil, err
		}
		if err = r.validatePlan(); err != nil {
			return nil, err
		}
		if err = r.loadProgress(); err != nil {
			return nil, err
		}
		if _, err = r.observe(ctx, r.operations()); err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		files, e := r.observe(ctx, nil)
		if e != nil {
			return nil, e
		}
		r.plan = apkRemovalHostRestorePlan{Schema: "syswarden-apk-missing-host-restoration/v1", OriginalSHA256: j.digest, HostSHA256: j.record.OriginalHostSHA256, Files: []string{}}
		for _, name := range files {
			if r.entries[name].Kind == "directory" {
				r.plan.Directories = append(r.plan.Directories, name)
			} else if r.entries[name].Kind == "symlink" {
				if apkRemovalDormantRunlevelPath(name) {
					r.plan.RunlevelLinks = append(r.plan.RunlevelLinks, name)
				} else {
					r.plan.Links = append(r.plan.Links, name)
				}
			} else {
				r.plan.Files = append(r.plan.Files, name)
			}
		}
		if len(r.plan.Directories) != 0 {
			r.plan.Schema = "syswarden-apk-missing-host-restoration/v2"
		}
		if len(r.plan.Links) != 0 {
			r.plan.Schema = "syswarden-apk-missing-host-restoration/v3"
		}
		if len(r.plan.RunlevelLinks) != 0 {
			r.plan.Schema = "syswarden-apk-missing-host-restoration/v4"
			r.plan.ServiceEffects = &apkRemovalRunlevelEffects{RestoresBootMembership: true}
		}
		r.planRaw, err = apkExecutionJSON(r.plan)
		if err != nil {
			return nil, err
		}
		if err = r.validatePlan(); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	return r, nil
}
func (r *apkRemovalHostRestorer) Close() error {
	if r == nil || r.closed {
		return nil
	}
	r.closed = true
	if r.attempt == nil {
		return nil
	}
	a := r.attempt
	r.attempt = nil
	return errors.Join(a.file.Close(), a.root.Close())
}
func (r *apkRemovalHostRestorer) Review() []byte {
	if r == nil || r.closed {
		return nil
	}
	return bytes.Clone(r.planRaw)
}

// Review must re-observe current host state and durable progress. A cached plan
// alone is not a fresh review after another writer changes administrator state.
func (r *apkRemovalHostRestorer) reviewCurrent(ctx context.Context) ([]byte, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	if r.attempt != nil {
		if err := r.revalidateProgress(); err != nil {
			return nil, err
		}
	}
	if _, err := r.observe(ctx, r.operations()); err != nil {
		return nil, err
	}
	return r.Review(), nil
}

func apkRemovalRestorableAttributes(e apkRemovalHostEntry) bool {
	return e.AttributesSHA256 == apkTransitionDigest(nil) || e.SELinuxLabelOnly
}
func apkRemovalHostRestoreEligible(e apkRemovalHostEntry) bool {
	// Links are staged without following their target or writing attributes.
	// Their complete own-attribute witness must already match the new inode.
	if e.Kind == "symlink" {
		return validSHA256(e.AttributesSHA256) && apkRemovalConfigurationTree(e.Path) != ""
	}
	if (e.Kind != "file" && e.Kind != "directory") || !apkRemovalRestorableAttributes(e) {
		return false
	}
	for _, tree := range []string{"etc/syswarden", "etc/init.d", "etc/conf.d", "etc/nftables.d", "etc/wireguard"} {
		if strings.HasPrefix(e.Path, tree+"/") || e.Kind == "directory" && e.Path == tree {
			return true
		}
	}
	return e.Kind == "file" && e.Path == "etc/nftables.nft"
}

// Sorted canonical directory paths put every parent before its descendants.
// File-only v1 plans keep their exact encoding and order on reopen.
func (r *apkRemovalHostRestorer) operations() []string {
	names := append([]string{}, r.plan.Directories...)
	names = append(names, r.plan.Files...)
	names = append(names, r.plan.Links...)
	return append(names, r.plan.RunlevelLinks...)
}
func apkRemovalConfigurationTree(name string) string {
	for _, tree := range []string{"etc/syswarden", "etc/nftables.d", "etc/wireguard"} {
		if strings.HasPrefix(name, tree+"/") {
			return tree
		}
	}
	return ""
}

// Only direct links to an inventoried regular file in the same retained data
// tree are recoverable by the ordinary file path. The separate prospective
// dormant-service scope admits only its two original runlevel links. Other
// service links, chains and external includes require separate recovery.
func (r *apkRemovalHostRestorer) validateLink(e apkRemovalHostEntry) error {
	if apkRemovalDormantRunlevelPath(e.Path) {
		return r.validateRunlevelLink(e)
	}
	target := path.Clean(path.Join(path.Dir(e.Path), e.Target))
	if path.IsAbs(e.Target) {
		target = strings.TrimPrefix(path.Clean(e.Target), "/")
	}
	tree := apkRemovalConfigurationTree(e.Path)
	to, ok := r.entries[target]
	if tree == "" || apkRemovalConfigurationTree(target) != tree || !ok || to.Kind != "file" || !apkRemovalHostRestoreEligible(to) {
		return errors.New("APK missing link has an external, chained or unaccounted target")
	}
	return nil
}
func (r *apkRemovalHostRestorer) validatePlan() error {
	if r.plan.OriginalSHA256 != r.journal.digest || r.plan.HostSHA256 != r.journal.record.OriginalHostSHA256 || len(r.operations()) == 0 || len(r.operations()) > 64 {
		return errors.New("APK host restoration plan is incomplete or exceeds its scope")
	}
	schema := "syswarden-apk-missing-host-restoration/v1"
	if len(r.plan.Directories) != 0 {
		schema = "syswarden-apk-missing-host-restoration/v2"
	}
	if len(r.plan.Links) != 0 {
		schema = "syswarden-apk-missing-host-restoration/v3"
	}
	if len(r.plan.RunlevelLinks) != 0 {
		schema = "syswarden-apk-missing-host-restoration/v4"
		if r.dormant == nil || r.checkServices == nil || r.plan.ServiceEffects == nil || *r.plan.ServiceEffects != (apkRemovalRunlevelEffects{RestoresBootMembership: true}) {
			return errors.New("APK runlevel restoration lacks its explicit service-effects review")
		}
	} else if r.plan.ServiceEffects != nil {
		return errors.New("APK file restoration cannot imply service effects")
	}
	if r.plan.Schema != schema {
		return errors.New("APK host restoration schema differs from its entry scope")
	}
	for kind, names := range map[string][]string{"file": r.plan.Files, "directory": r.plan.Directories, "symlink": r.plan.Links, "runlevel": r.plan.RunlevelLinks} {
		previous := ""
		entryKind := kind
		if kind == "runlevel" {
			entryKind = "symlink"
		}
		for _, name := range names {
			e, ok := r.entries[name]
			parent := r.entries[path.Dir(name)]
			if !ok || name <= previous || e.Kind != entryKind || !r.restoreEligible(e) || parent.Kind != "directory" || !apkRemovalRestorableAttributes(parent) {
				return errors.New("APK missing entry needs a separate metadata or ownership recovery contract")
			}
			if (kind == "runlevel") != apkRemovalDormantRunlevelPath(name) {
				return errors.New("APK service link is outside its separate reviewed scope")
			}
			if entryKind == "symlink" {
				if err := r.validateLink(e); err != nil {
					return err
				}
			}
			previous = name
		}
	}
	return nil
}

func (r *apkRemovalHostRestorer) check(ctx context.Context) error {
	if ctx == nil || r == nil || r.closed || r.failed || r.lease == nil || r.lease.lock == nil || !r.lease.lock.held || r.lease.lock.root == nil || r.lease.lock.root.Name() != r.host {
		return errors.New("APK host restoration lost native exclusion")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.lease.Revalidate(ctx); err != nil {
		return err
	}
	if err := r.checkConsumers(ctx); err != nil {
		return err
	}
	if err := r.journal.Revalidate(ctx); err != nil {
		return err
	}
	plan := r.journal.record.Plan
	digest, err := apkRemovalBarrierPlanDigest(plan)
	o := r.lease.Observation
	if err != nil || digest != o.PlanSHA256 || o.OriginalHandlesReaped != 4 || o.BootID != plan.Original.BootID || !reflect.DeepEqual(r.lease.lock.proposal, plan.Lock) {
		return errors.New("APK host restoration recovery lease differs from original transaction")
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != o.BootID {
		return errors.Join(errors.New("APK host restoration boot differs from live recovery custody"), err)
	}
	snapshot, err := r.journal.originalSnapshot()
	if err != nil {
		return err
	}
	original, readErr := readAPKRemovalOriginalSnapshot(snapshot, plan.SnapshotSHA256, plan.Original)
	if err = errors.Join(readErr, snapshot.Close()); err != nil {
		return err
	}
	for name, want := range map[string][]byte{"etc/apk/world": original.World, "lib/apk/db/installed": original.Database} {
		limit := int64(apkRemovalSnapshotWorldLimit)
		if name == "lib/apk/db/installed" {
			limit = maximumAPKInstalledDatabaseSize
		}
		_, raw, e := apkLauncherReadFile(ctx, r.lease.lock.root, name, limit, 0, true)
		if e != nil || !bytes.Equal(want, raw) {
			return errors.Join(errors.New("APK host restoration refuses changed package or dependency state"), e)
		}
	}
	if o.WorldSHA256 != apkTransitionDigest(original.World) || o.DatabaseSHA256 != apkTransitionDigest(original.Database) {
		return errors.New("APK recovery lease lacks exact original database binding")
	}
	if err = r.lease.Revalidate(ctx); err != nil {
		return err
	}
	if r.attempt != nil {
		if err = r.checkAttempt(); err != nil {
			return err
		}
	}
	if err := r.checkDormantServices(ctx); err != nil {
		return err
	}
	if err := r.checkConsumers(ctx); err != nil {
		return err
	}
	// Both live custody checks bracket full evidence validation. This final sweep
	// also rejects evidence changed by an intervening observer or guard. No digest
	// result is cached across checks, host observations or file publications.
	if err := r.journal.Revalidate(ctx); err != nil {
		return err
	}
	// Hashing can take time. Reobserve live exclusion after the final sweep.
	if err := r.lease.Revalidate(ctx); err != nil {
		return err
	}
	if err := r.checkConsumers(ctx); err != nil {
		return err
	}
	// The separate manager guard must also be fresh after the final full sweep.
	// Its bounded input observer does not recursively rehash retained payloads.
	return r.checkDormantServices(ctx)
}
func (r *apkRemovalHostRestorer) checkAttempt() error {
	name := r.journal.digest + "-host-restoration"
	expected := filepath.Join(filepath.Dir(r.journal.path), name)
	if err := attestRetainedDirectoryParent(expected, r.attempt, false); err != nil {
		return err
	}
	info, err := r.attempt.file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.Join(errors.New("APK restoration attempt is not private"), err)
	}
	return nil
}

// Every entry outside the reviewed missing scope remains byte-for-byte and
// identity-for-identity unchanged. New directory identities require exact durable
// receipts, and their membership changes only for approved missing descendants.
func (r *apkRemovalHostRestorer) observe(ctx context.Context, allowed []string) ([]string, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	current, err := captureAPKRemovalHostAttributes(ctx, r.host)
	if err != nil {
		return nil, err
	}
	rows := map[string]apkRemovalHostEntry{}
	for _, e := range current.Entries {
		rows[e.Path] = e
	}
	accepted := map[string]bool{}
	for _, name := range allowed {
		accepted[name] = true
	}
	missing := []string{}
	for _, e := range r.original.Entries {
		got, ok := rows[e.Path]
		if (e.Kind == "file" || e.Kind == "directory" || e.Kind == "symlink") && (!ok || got.Kind == "absent") {
			if !r.restoreEligible(e) || allowed != nil && !accepted[e.Path] {
				return nil, errors.New("APK host loss exceeds reviewed file and directory scope")
			}
			if e.Kind == "symlink" {
				if err := r.validateLink(e); err != nil {
					return nil, err
				}
			}
			if _, wasApplied := r.applied[e.Path]; wasApplied {
				return nil, errors.New("APK restored entry disappeared")
			}
			if p, prepared := r.prepared[e.Path]; prepared {
				if err := r.verifyStaged(p); err != nil {
					return nil, err
				}
			}
			missing = append(missing, e.Path)
			continue
		}
		if !ok {
			return nil, errors.New("APK original host entry is missing")
		}
		if p, applied := r.applied[e.Path]; applied {
			e.Identity = p.Identity
		} else if p, prepared := r.prepared[e.Path]; prepared {
			if !apkRemovalPreparedIdentity(p.Identity, got.Identity) {
				return nil, errors.New("APK target is not the exact staged recovery inode")
			}
			if _, err := r.attempt.root.Lstat(r.stageName(e.Path)); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.Join(errors.New("APK restoration stage and target are ambiguous"), err)
			}
			e.Identity = got.Identity
		} else if accepted[e.Path] {
			return nil, errors.New("APK restoration found a planned entry without its preparation receipt")
		}
		if e.Kind == "directory" {
			continue
		}
		if !reflect.DeepEqual(e, got) {
			return nil, errors.New("APK host restoration refuses changed administrator or runtime state")
		}
	}
	absent := map[string]bool{}
	for _, name := range missing {
		absent[name] = true
	}
	for _, e := range r.original.Entries {
		if e.Kind != "directory" || absent[e.Path] {
			continue
		}
		want := e
		if p, applied := r.applied[e.Path]; applied {
			want.Identity = p.Identity
		} else if p, prepared := r.prepared[e.Path]; prepared {
			if !apkRemovalPreparedIdentity(p.Identity, rows[e.Path].Identity) {
				return nil, errors.New("APK restored directory is not its prepared inode")
			}
			want.Identity = rows[e.Path].Identity
		}
		want.Children = nil
		for _, child := range e.Children {
			if !absent[path.Join(e.Path, child)] {
				want.Children = append(want.Children, child)
			}
		}
		if !reflect.DeepEqual(want, rows[e.Path]) {
			return nil, errors.New("APK host restoration ancestry, attributes or membership changed")
		}
	}
	for name := range rows {
		if _, ok := r.entries[name]; !ok {
			return nil, errors.New("APK host restoration found unrelated new state")
		}
	}
	sort.Strings(missing)
	if err = r.check(ctx); err != nil {
		return nil, err
	}
	return missing, nil
}

func (r *apkRemovalHostRestorer) stageName(name string) string {
	return "stage-" + apkTransitionDigest([]byte(name))
}
func (r *apkRemovalHostRestorer) recordName(kind, name string) string {
	return kind + "-" + apkTransitionDigest([]byte(name)) + ".json"
}
func apkRemovalPreparedIdentity(before, after apkTransitionIdentity) bool {
	before.ChangedSec = after.ChangedSec
	before.ChangedNS = after.ChangedNS
	return before == after
}
func (r *apkRemovalHostRestorer) verifyStaged(p apkRemovalHostRestoreFile) error {
	e := r.entries[p.Path]
	if e.Kind == "symlink" {
		return r.verifyStagedLink(p, e)
	}
	f, err := r.attempt.root.OpenFile(r.stageName(p.Path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || apkRemovalHostIdentity(info) != p.Identity {
		return errors.Join(errors.New("APK restoration stage identity differs"), err)
	}
	if e.Kind == "directory" {
		names, readErr := f.Readdirnames(1)
		if !errors.Is(readErr, io.EOF) || len(names) != 0 {
			return errors.Join(errors.New("APK staged directory is not empty"), readErr)
		}
	} else {
		raw, readErr := io.ReadAll(io.LimitReader(f, int64(len(e.Content))+1))
		if readErr != nil || !bytes.Equal(raw, e.Content) {
			return errors.Join(errors.New("APK restoration stage content differs"), readErr)
		}
	}
	attrs, err := apkRemovalDescriptorAttributes(f)
	if err != nil || attrs != e.AttributesSHA256 {
		return errors.Join(errors.New("APK restoration stage attributes differ"), err)
	}
	after, err := r.attempt.root.Lstat(r.stageName(p.Path))
	if err != nil || apkRemovalHostIdentity(after) != p.Identity {
		return errors.Join(errors.New("APK restoration stage changed"), err)
	}
	return nil
}
func (r *apkRemovalHostRestorer) validateFileRecord(p apkRemovalHostRestoreFile, name string) error {
	e, ok := r.entries[name]
	id := p.Identity
	schema := "syswarden-apk-host-restored-file/v1"
	links := uint64(1)
	if e.Kind == "directory" {
		schema = "syswarden-apk-host-restored-directory/v1"
		links = 0
	} else if e.Kind == "symlink" {
		schema = "syswarden-apk-host-restored-symlink/v1"
	}
	if !ok || (e.Kind != "file" && e.Kind != "directory" && e.Kind != "symlink") || p.Schema != schema || p.PlanSHA256 != apkTransitionDigest(r.planRaw) || p.Path != name || id.Inode == 0 || id.Device != e.Identity.Device || id.Mode != e.Identity.Mode || id.UID != e.Identity.UID || id.GID != e.Identity.GID || id.Links != links || id.Size != e.Identity.Size || id.ModifiedSec != e.Identity.ModifiedSec || id.ModifiedNS != e.Identity.ModifiedNS {
		return errors.New("APK restoration inode receipt differs from the approved file")
	}
	return nil
}
func (r *apkRemovalHostRestorer) loadProgress() error {
	allowed := map[string]bool{"plan.json": true}
	for _, name := range r.operations() {
		for _, kind := range []string{"prepared", "applied"} {
			leaf := r.recordName(kind, name)
			if _, err := r.attempt.root.Lstat(leaf); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			raw, err := readAPKTransitionBytes(r.attempt, leaf, 4096)
			if err != nil {
				return err
			}
			var p apkRemovalHostRestoreFile
			if err = decodeAPKTransitionJSON(raw, &p); err != nil {
				return err
			}
			if err = r.validateFileRecord(p, name); err != nil {
				return err
			}
			allowed[leaf] = true
			if kind == "prepared" {
				r.prepared[name] = p
			} else {
				r.applied[name] = p
			}
		}
		p, prepared := r.prepared[name]
		a, applied := r.applied[name]
		if applied && (!prepared || !apkRemovalPreparedIdentity(p.Identity, a.Identity)) {
			return errors.New("APK restoration applied receipt lacks its exact prepared inode")
		}
		if prepared && !applied {
			allowed[r.stageName(name)] = true
		}
	}
	f, err := r.attempt.root.Open(".")
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(3*64 + 2)
	err = errors.Join(err, f.Close())
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, name := range names {
		if !allowed[name] {
			return errors.New("APK restoration contains partial or unexpected custody")
		}
	}
	return nil
}

// Re-read durable custody instead of trusting only maps retained in memory.
// The temporary view cannot alter this publisher's accepted progress state.
func (r *apkRemovalHostRestorer) revalidateProgress() error {
	if err := r.checkAttempt(); err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(r.attempt, "plan.json", 64<<10)
	if err != nil || !bytes.Equal(raw, r.planRaw) {
		return errors.Join(errors.New("APK restoration review changed on disk"), err)
	}
	observed := *r
	observed.prepared = map[string]apkRemovalHostRestoreFile{}
	observed.applied = map[string]apkRemovalHostRestoreFile{}
	if err = observed.loadProgress(); err != nil {
		return err
	}
	if !reflect.DeepEqual(r.prepared, observed.prepared) || !reflect.DeepEqual(r.applied, observed.applied) {
		return errors.New("APK restoration receipts changed during custody")
	}
	return nil
}

func apkRemovalRestoreWrite(d *pinnedServiceDirectory, name string, raw []byte) error {
	f, err := d.root.OpenFile("."+name+".pending", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if err = errors.Join(e, f.Sync(), f.Close(), d.sync()); err != nil {
		return err
	}
	if err = unix.Renameat2(d.fd, "."+name+".pending", d.fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return d.sync()
}

// Apply consumes the exact separate review. Progress records never claim
// service activation, kernel-rule restoration or terminal recovery completion.
// A resumed call trusts only its exact staged inode, never an existing filename.
func (r *apkRemovalHostRestorer) Apply(ctx context.Context, approval string) (result error) {
	if r == nil || r.closed || r.failed || !validSHA256(approval) || approval != apkTransitionDigest(r.planRaw) {
		return errors.New("APK host restoration requires its exact separate review")
	}
	defer func() {
		if result != nil {
			r.failed = true
		}
	}()
	if r.attempt != nil {
		if err := r.revalidateProgress(); err != nil {
			return err
		}
	}
	if _, err := r.observe(ctx, r.operations()); err != nil {
		return err
	}
	if err := r.journal.authenticateRelease(ctx, r.keys); err != nil {
		return err
	}
	if r.attempt == nil {
		name := r.journal.digest + "-host-restoration"
		if err := r.journal.parent.root.Mkdir(name, 0700); err != nil {
			return err
		}
		if err := r.journal.parent.sync(); err != nil {
			return err
		}
		var err error
		r.attempt, err = openExistingPinnedServiceDirectory(filepath.Join(filepath.Dir(r.journal.path), name))
		if err != nil {
			return err
		}
		if err = unix.Flock(r.attempt.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return err
		}
		if err = apkRemovalRestoreWrite(r.attempt, "plan.json", r.planRaw); err != nil {
			return err
		}
	}
	for _, name := range r.operations() {
		if err := r.revalidateProgress(); err != nil {
			return err
		}
		if _, err := r.observe(ctx, r.operations()); err != nil {
			return err
		}
		if _, done := r.applied[name]; done {
			continue
		}
		if err := r.restoreOne(ctx, name); err != nil {
			return err
		}
	}
	if err := r.revalidateProgress(); err != nil {
		return err
	}
	missing, err := r.observe(ctx, r.operations())
	if err != nil {
		return err
	}
	if len(missing) != 0 {
		return errors.New("APK host restoration remains incomplete")
	}
	return r.check(ctx)
}

func (r *apkRemovalHostRestorer) restoreOne(ctx context.Context, name string) (result error) {
	e := r.entries[name]
	parentPath := filepath.Join(r.host, path.Dir(name))
	ancestry, err := pinAPKOriginalAncestry(parentPath)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKOriginalAncestry(ancestry)) }()
	parent, err := openExistingPinnedServiceDirectory(parentPath)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.file.Close(), parent.root.Close()) }()
	verifyParent := func() error {
		if err := revalidateAPKOriginalAncestry(ancestry); err != nil {
			return err
		}
		if err := attestRetainedDirectoryParent(parentPath, parent, false); err != nil {
			return err
		}
		info, err := parent.file.Stat()
		expected := r.entries[path.Dir(name)].Identity
		if p, restored := r.applied[path.Dir(name)]; restored {
			expected = p.Identity
		}
		if err != nil || apkRemovalHostIdentity(info) != expected {
			return errors.Join(errors.New("APK restoration parent differs"), err)
		}
		attrs, err := apkRemovalDescriptorAttributes(parent.file)
		if err != nil || attrs != r.entries[path.Dir(name)].AttributesSHA256 {
			return errors.Join(errors.New("APK restoration parent has attributes requiring separate recovery"), err)
		}
		info, err = r.attempt.file.Stat()
		if err != nil || apkRemovalHostIdentity(info).Device != e.Identity.Device {
			return errors.Join(errors.New("APK restoration requires atomic publication on the original filesystem"), err)
		}
		return r.check(ctx)
	}
	if err = verifyParent(); err != nil {
		return err
	}
	prepared, ok := r.prepared[name]
	if !ok {

		if e.Kind == "symlink" {
			var err error
			prepared, err = r.stageLink(name, e)
			if err != nil {
				return err
			}
		} else {
			var f *os.File
			var err error
			schema := "syswarden-apk-host-restored-file/v1"
			if e.Kind == "directory" {
				schema = "syswarden-apk-host-restored-directory/v1"
				if err = r.attempt.root.Mkdir(r.stageName(name), 0700); err != nil {
					return err
				}
				f, err = r.attempt.root.OpenFile(r.stageName(name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			} else {
				f, err = r.attempt.root.OpenFile(r.stageName(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
			}
			if err != nil {
				return err
			}
			var writeErr, timeErr error
			if e.Kind == "file" {
				var n int
				n, writeErr = f.Write(e.Content)
				if writeErr == nil && n != len(e.Content) {
					writeErr = io.ErrShortWrite
				}
				timeErr = unix.UtimesNanoAt(int(f.Fd()), "", []unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Sec: e.Identity.ModifiedSec, Nsec: e.Identity.ModifiedNS}}, unix.AT_EMPTY_PATH)
			}
			modeErr := f.Chmod(os.FileMode(e.Identity.Mode & 0777))
			syncErr := f.Sync()
			info, statErr := f.Stat()
			if err = errors.Join(writeErr, modeErr, timeErr, syncErr, statErr, f.Close(), r.attempt.sync()); err != nil {
				return err
			}
			prepared = apkRemovalHostRestoreFile{schema, apkTransitionDigest(r.planRaw), name, apkRemovalHostIdentity(info)}
		}
		if err = r.validateFileRecord(prepared, name); err != nil {
			return err
		}
		if err = r.verifyStaged(prepared); err != nil {
			return err
		}
		raw, err := apkExecutionJSON(prepared)
		if err != nil {
			return err
		}
		if err = apkRemovalRestoreWrite(r.attempt, r.recordName("prepared", name), raw); err != nil {
			return err
		}
		r.prepared[name] = prepared
	}
	if _, err := r.observe(ctx, r.operations()); err != nil {
		return err
	}
	if err = verifyParent(); err != nil {
		return err
	}
	if _, err = parent.root.Lstat(path.Base(name)); errors.Is(err, os.ErrNotExist) {
		if err = r.verifyStaged(prepared); err != nil {
			return err
		}
		// NOREPLACE preserves administrator files appearing after the final check.
		if err = r.publish(r.attempt.fd, r.stageName(name), parent.fd, path.Base(name), unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err = errors.Join(parent.sync(), r.attempt.sync()); err != nil {
		return err
	}
	if _, err = r.observe(ctx, r.operations()); err != nil {
		return err
	}
	if err = verifyParent(); err != nil {
		return err
	}
	info, err := parent.root.Lstat(path.Base(name))
	if err != nil {
		return err
	}
	applied := prepared
	applied.Identity = apkRemovalHostIdentity(info)
	if !apkRemovalPreparedIdentity(prepared.Identity, applied.Identity) {
		return errors.New("APK restored inode differs before receipt")
	}
	raw, err := apkExecutionJSON(applied)
	if err != nil {
		return err
	}
	if err = apkRemovalRestoreWrite(r.attempt, r.recordName("applied", name), raw); err != nil {
		return err
	}
	r.applied[name] = applied
	return nil
}

func (r *apkRemovalHostRestorer) verifyStagedLink(p apkRemovalHostRestoreFile, e apkRemovalHostEntry) error {
	name := r.stageName(p.Path)
	before, err := r.attempt.root.Lstat(name)
	if err != nil || apkRemovalHostIdentity(before) != p.Identity {
		return errors.Join(errors.New("APK staged link identity differs"), err)
	}
	target, err := r.attempt.root.Readlink(name)
	if err != nil || target != e.Target {
		return errors.Join(errors.New("APK staged link target differs"), err)
	}
	attrs, err := nativeUpdateDataAttributes(r.attempt.root, name)
	if err != nil || attrs != e.AttributesSHA256 {
		return errors.Join(errors.New("APK staged link attributes differ"), err)
	}
	after, err := r.attempt.root.Lstat(name)
	if err != nil || apkRemovalHostIdentity(after) != p.Identity {
		return errors.Join(errors.New("APK staged link changed"), err)
	}
	return nil
}

func (r *apkRemovalHostRestorer) stageLink(name string, e apkRemovalHostEntry) (apkRemovalHostRestoreFile, error) {
	var empty apkRemovalHostRestoreFile
	stage := r.stageName(name)
	if err := r.attempt.root.Symlink(e.Target, stage); err != nil {
		return empty, err
	}
	// AT_SYMLINK_NOFOLLOW updates the new link itself, never its target.
	if err := unix.UtimesNanoAt(r.attempt.fd, stage, []unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Sec: e.Identity.ModifiedSec, Nsec: e.Identity.ModifiedNS}}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return empty, err
	}
	if err := r.attempt.sync(); err != nil {
		return empty, err
	}
	info, err := r.attempt.root.Lstat(stage)
	if err != nil {
		return empty, err
	}
	return apkRemovalHostRestoreFile{"syswarden-apk-host-restored-symlink/v1", apkTransitionDigest(r.planRaw), name, apkRemovalHostIdentity(info)}, nil
}
