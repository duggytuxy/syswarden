//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/pkg/preparationdebt"
)

// Retirement records bind closed directory contents, including link count,
// size and timestamps. The generic host identity intentionally projects those
// fields away for directory anchors and must not be used for this contract.
func apkRetirementDirectoryIdentity(info os.FileInfo) apkTransitionIdentity {
	if info == nil || !info.IsDir() {
		return apkTransitionIdentity{}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return apkTransitionIdentity{}
	}
	return apkTransitionStat(st)
}

type apkRetirementFile struct {
	file     *os.File
	identity apkTransitionIdentity
	raw      []byte
	sha      string
}

// This storage component owns only newly created catalog descriptors. Its
// source descriptors are borrowed from the actual original supervisor store.
// It cannot issue a process owner, approval, ACK or recovery authority.
type apkRetirementDisk struct {
	owner                                                   *apkRetirementDisk
	parent, source, transactionDirectory                    *pinnedServiceDirectory
	catalog, entry                                          *pinnedServiceDirectory
	transaction                                             string
	sourceIdentity, transactionIdentity                     apkTransitionIdentity
	sourceFiles                                             map[string]apkRetirementFile
	records                                                 map[string]apkRetirementFile
	head                                                    *os.File
	headIdentity                                            apkTransitionIdentity
	headRaw                                                 []byte
	intent                                                  preparationdebt.Intent
	intentSHA, commitSHA                                    string
	attempted, prepared, renamed, committed, failed, closed bool
	closeErr                                                error
}

func (d *apkRetirementDisk) initialize(ctx context.Context) (result error) {
	if d == nil || d.owner != d || d.attempted || d.parent == nil || d.source == nil || d.transactionDirectory == nil {
		return errors.New("APK retirement storage requires its unused original descriptors")
	}
	if d.intent.Schema == "" {
		d.intent.Schema = preparationdebt.IntentSchema
	}
	if d.intent.Schema != preparationdebt.EmptyRepositoriesIntentSchema && d.intent.Schema != preparationdebt.IntentSchema && d.intent.Schema != preparationdebt.NoEffectIntentSchema && d.intent.Schema != preparationdebt.PrefixIntentSchema {
		return errors.New("APK retirement storage profile is unavailable")
	}
	if d.intent.Schema == preparationdebt.PrefixIntentSchema && (d.intent.PrefixCount < 1 || d.intent.PrefixCount > 3) || d.intent.Schema != preparationdebt.PrefixIntentSchema && d.intent.PrefixCount != 0 {
		return errors.New("APK retirement prefix inventory is outside its exact profile")
	}
	d.attempted = true
	defer func() {
		if result != nil {
			d.failed = true
		}
	}()
	if err := d.checkSource(ctx); err != nil {
		return err
	}
	if err := checkAPKRemovalWitnessFilesystem(d.parent); err != nil {
		return err
	}
	name := filepath.Base(preparationdebt.CatalogRoot)
	// Protected root-only ancestry is trusted against privileged replacement.
	// mkdir does not return a descriptor atomically; pin immediately, then check
	// the name before content publication. No hostile-root exclusion is claimed.
	// Existing empty, pending and committed catalogs are all ineligible for
	// this first-entry-only writer. Nothing is adopted, repaired or removed.
	if err := d.parent.root.Mkdir(name, 0700); err != nil {
		return errors.Join(errors.New("APK retirement first catalog must be exclusively created"), err)
	}
	var err error
	d.catalog, err = openExistingPinnedServiceDirectory(filepath.Join(d.parent.root.Name(), name))
	if err != nil {
		return err
	}
	if err := unix.Flock(d.catalog.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if err := d.checkDirectory(d.parent, name, d.catalog); err != nil {
		return err
	}
	if err := d.parent.file.Sync(); err != nil {
		return err
	}
	info, err := d.catalog.file.Stat()
	if err != nil {
		return err
	}
	id := apkRemovalHostIdentity(info)
	header := preparationdebt.Catalog{Schema: preparationdebt.CatalogSchema, Capacity: preparationdebt.MaximumEntries, Directory: preparationdebt.DirectoryAnchor{Device: id.Device, Inode: id.Inode, Mode: id.Mode, UID: id.UID, GID: id.GID}, FirstTransaction: d.transaction}
	raw, err := preparationdebt.CanonicalBytes(header)
	if err != nil {
		return err
	}
	if err := d.publish(ctx, d.catalog, "catalog.json", "catalog.json", raw); err != nil {
		return err
	}
	d.head, err = d.catalog.root.OpenFile("head.log", os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	if err := errors.Join(d.head.Chmod(0400), d.head.Sync(), d.catalog.file.Sync()); err != nil {
		return err
	}
	info, err = d.head.Stat()
	if err != nil {
		return err
	}
	d.headIdentity = apkRemovalHostIdentity(info)
	entryName := preparationdebt.EntryName(1)
	if err := d.catalog.root.Mkdir(entryName, 0700); err != nil {
		return err
	}
	d.entry, err = openExistingPinnedServiceDirectory(filepath.Join(d.catalog.root.Name(), entryName))
	if err != nil {
		return err
	}
	if err := d.checkDirectory(d.catalog, entryName, d.entry); err != nil {
		return err
	}
	if err := d.catalog.file.Sync(); err != nil {
		return err
	}
	d.intent.CatalogSHA256 = preparationdebt.Digest(raw)
	d.intent.Entry = 1
	d.intent.Archive = entryName + "/archive"
	d.intent.Transaction = d.transaction
	d.intent.SourceRoot = preparationdebt.Identity(d.sourceIdentity)
	d.intent.Objects = []preparationdebt.Object{{Path: d.transaction, Identity: preparationdebt.Identity(d.transactionIdentity)}}
	for name, file := range d.sourceFiles {
		d.intent.Objects = append(d.intent.Objects, preparationdebt.Object{Path: name, Identity: preparationdebt.Identity(file.identity), SHA256: file.sha})
	}
	sort.Slice(d.intent.Objects, func(i, j int) bool { return d.intent.Objects[i].Path < d.intent.Objects[j].Path })
	intentRaw, err := preparationdebt.CanonicalBytes(d.intent)
	if err != nil {
		return err
	}
	if err := d.publish(ctx, d.entry, "intent.json", entryName+"/intent.json", intentRaw); err != nil {
		return err
	}
	d.intentSHA = preparationdebt.Digest(intentRaw)
	if err := d.appendHead(ctx, preparationdebt.Head{Schema: preparationdebt.HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: d.intentSHA}); err != nil {
		return err
	}
	d.prepared = true
	return d.check(ctx)
}

func (d *apkRetirementDisk) archive(ctx context.Context) (result error) {
	if d == nil || d.owner != d || !d.prepared || d.renamed || d.failed || d.closed {
		return errors.New("APK retirement archive requires its original prepared storage")
	}
	defer func() {
		if result != nil {
			d.failed = true
		}
	}()
	if err := d.check(ctx); err != nil {
		return err
	}
	// NOREPLACE protects the destination. It does not condition the source on
	// inode equality. Recheck immediately before and after, and never roll back
	// or unlink an unexpected entry. A substitution leaves pending refusal debt.
	if err := d.checkSource(ctx); err != nil {
		return err
	}
	if err := unix.Renameat2(d.parent.fd, filepath.Base(preparationdebt.ActiveRoot), d.entry.fd, "archive", unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	d.renamed = true
	if err := errors.Join(d.parent.file.Sync(), d.entry.file.Sync()); err != nil {
		return err
	}
	info, err := d.source.file.Stat()
	if err != nil {
		return err
	}
	after := apkRetirementDirectoryIdentity(info)
	compare := after
	compare.ChangedSec = d.sourceIdentity.ChangedSec
	compare.ChangedNS = d.sourceIdentity.ChangedNS
	if compare != d.sourceIdentity {
		return errors.New("APK retirement rename changed the original directory beyond its change time")
	}
	d.sourceIdentity = after
	return d.check(ctx)
}

func (d *apkRetirementDisk) commit(ctx context.Context) (result error) {
	if d == nil || d.owner != d || !d.renamed || d.committed || d.failed || d.closed {
		return errors.New("APK retirement commit requires the original archived storage")
	}
	defer func() {
		if result != nil {
			d.failed = true
		}
	}()
	if err := d.check(ctx); err != nil {
		return err
	}
	commitSchema, outcome := preparationdebt.CommitSchema, "exact-restoration-archived"
	if d.intent.Schema == preparationdebt.NoEffectIntentSchema {
		commitSchema, outcome = preparationdebt.NoEffectCommitSchema, "no-effect-abort-archived"
	}
	if d.intent.Schema == preparationdebt.PrefixIntentSchema {
		commitSchema, outcome = preparationdebt.PrefixCommitSchema, "settled-prefix-restoration-archived"
	}
	if d.intent.Schema == preparationdebt.EmptyRepositoriesIntentSchema {
		commitSchema, outcome = preparationdebt.EmptyRepositoriesCommitSchema, preparationdebt.FirstHookOutcome
	}
	commit := preparationdebt.Commit{Schema: commitSchema, NativeResume: d.intent.Schema == preparationdebt.EmptyRepositoriesIntentSchema, Entry: 1, IntentSHA256: d.intentSHA, ArchiveRoot: preparationdebt.Identity(d.sourceIdentity), Outcome: outcome, TerminalReceiptSHA256: d.intent.TerminalReceiptSHA256}
	raw, err := preparationdebt.CanonicalBytes(commit)
	if err != nil {
		return err
	}
	if err := d.publish(ctx, d.entry, "commit.json", preparationdebt.EntryName(1)+"/commit.json", raw); err != nil {
		return err
	}
	d.commitSHA = preparationdebt.Digest(raw)
	if err := d.appendHead(ctx, preparationdebt.Head{Schema: preparationdebt.HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: preparationdebt.Digest(d.headRaw), RecordSHA256: d.commitSHA}); err != nil {
		return err
	}
	if err := d.check(ctx); err != nil {
		return err
	}
	// A complete surviving catalog is independently inspectable before any
	// channel ACK. Only this return after all Sync calls confirms writer success.
	d.committed = true
	return nil
}

func (d *apkRetirementDisk) publish(ctx context.Context, directory *pinnedServiceDirectory, name, key string, raw []byte) error {
	if ctx == nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > preparationdebt.RecordLimit {
		return errors.New("APK retirement immutable record exceeds its bounded publication")
	}
	file, err := directory.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	if d.records == nil {
		d.records = map[string]apkRetirementFile{}
	}
	d.records[key] = apkRetirementFile{file: file, raw: bytes.Clone(raw), sha: preparationdebt.Digest(raw)}
	n, err := file.Write(raw)
	if err != nil || n != len(raw) {
		return errors.Join(err, io.ErrShortWrite)
	}
	if err := errors.Join(file.Chmod(0400), file.Sync(), directory.file.Sync()); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	record := d.records[key]
	record.identity = apkRemovalHostIdentity(info)
	d.records[key] = record
	return checkAPKRetirementFile(ctx, d.catalog.root, key, record)
}

func (d *apkRetirementDisk) appendHead(ctx context.Context, row preparationdebt.Head) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.checkHead(ctx); err != nil {
		return err
	}
	raw, err := preparationdebt.CanonicalBytes(row)
	if err != nil {
		return err
	}
	if len(d.headRaw)+len(raw) > preparationdebt.HeadLimit {
		return errors.New("APK retirement original head exceeds its bound")
	}
	n, err := d.head.WriteAt(raw, int64(len(d.headRaw)))
	if err != nil || n != len(raw) {
		return errors.Join(err, io.ErrShortWrite)
	}
	if err := d.head.Sync(); err != nil {
		return err
	}
	d.headRaw = append(d.headRaw, raw...)
	info, err := d.head.Stat()
	if err != nil {
		return err
	}
	d.headIdentity = apkRemovalHostIdentity(info)
	return d.checkHead(ctx)
}

func checkAPKRetirementFile(ctx context.Context, root *os.Root, name string, row apkRetirementFile) error {
	if ctx == nil || ctx.Err() != nil || row.file == nil {
		return errors.New("APK retirement lost an original retained file")
	}
	before, err := row.file.Stat()
	named, namedErr := root.Lstat(name)
	if err != nil || namedErr != nil || apkRemovalHostIdentity(before) != row.identity || apkRemovalHostIdentity(named) != row.identity || row.identity.Mode != 0100400 || row.identity.Links != 1 || row.identity.Size < 0 || row.identity.Size > preparationdebt.RecordLimit {
		return errors.Join(errors.New("APK retirement original file identity changed"), err, namedErr)
	}
	raw, err := io.ReadAll(io.NewSectionReader(row.file, 0, row.identity.Size))
	if err != nil || preparationdebt.Digest(raw) != row.sha {
		return errors.Join(errors.New("APK retirement original file bytes changed"), err)
	}
	after, err := row.file.Stat()
	named, namedErr = root.Lstat(name)
	if err != nil || namedErr != nil || apkRemovalHostIdentity(after) != row.identity || apkRemovalHostIdentity(named) != row.identity {
		return errors.Join(errors.New("APK retirement original file changed during inspection"), err, namedErr)
	}
	return ctx.Err()
}

func (d *apkRetirementDisk) checkDirectory(parent *pinnedServiceDirectory, name string, child *pinnedServiceDirectory) error {
	if parent == nil || child == nil {
		return errors.New("APK retirement directory custody is absent")
	}
	named, err := parent.root.Lstat(name)
	held, heldErr := child.file.Stat()
	root, rootErr := child.root.Stat(".")
	if err != nil || heldErr != nil || rootErr != nil || !os.SameFile(named, held) || !os.SameFile(held, root) || held.Mode()&os.ModeSymlink != 0 || !held.IsDir() || held.Mode().Perm() != 0700 || !serviceFileOwnedByCurrentUser(held) {
		return errors.Join(errors.New("APK retirement named directory differs from original custody"), err, heldErr, rootErr)
	}
	return nil
}

func (d *apkRetirementDisk) checkSource(ctx context.Context) error {
	expectedFiles := 15
	if d.intent.Schema == preparationdebt.EmptyRepositoriesIntentSchema {
		expectedFiles = 17
	}
	if d.intent.Schema == preparationdebt.PrefixIntentSchema && d.intent.PrefixCount >= 1 && d.intent.PrefixCount <= 3 {
		expectedFiles = 4 + 4*d.intent.PrefixCount
	}
	if d.intent.Schema == preparationdebt.NoEffectIntentSchema {
		expectedFiles = 3
	}
	if ctx == nil || ctx.Err() != nil || d.source == nil || d.parent == nil || d.transactionDirectory == nil || !validAPKRemovalPreparationTransaction(d.transaction) || len(d.sourceFiles) != expectedFiles {
		return errors.New("APK retirement original archive inventory is incomplete")
	}
	if err := attestRetainedDirectoryParent(d.parent.root.Name(), d.parent, false); err != nil {
		return err
	}
	name := filepath.Base(preparationdebt.ActiveRoot)
	parent := d.parent
	if d.renamed {
		parent = d.entry
		name = "archive"
		if _, err := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK retirement preserves a changed active source entry"), err)
		}
	}
	if err := d.checkDirectory(parent, name, d.source); err != nil {
		return err
	}
	info, err := d.source.file.Stat()
	if err != nil || apkRetirementDirectoryIdentity(info) != d.sourceIdentity {
		return errors.Join(errors.New("APK retirement original archive metadata changed"), err)
	}
	if err := d.checkDirectory(d.source, d.transaction, d.transactionDirectory); err != nil {
		return err
	}
	info, err = d.transactionDirectory.file.Stat()
	if err != nil || apkRetirementDirectoryIdentity(info) != d.transactionIdentity {
		return errors.Join(errors.New("APK retirement original transaction directory changed"), err)
	}
	if err := apkRemovalProducerDirectoryNames(d.source, map[string]bool{"head.log": true, d.transaction: true}); err != nil {
		return err
	}
	names := map[string]bool{}
	for name, row := range d.sourceFiles {
		if err := checkAPKRetirementFile(ctx, d.source.root, name, row); err != nil {
			return err
		}
		if name != "head.log" {
			names[filepath.Base(name)] = true
		}
	}
	if err := apkRemovalProducerDirectoryNames(d.transactionDirectory, names); err != nil {
		return err
	}
	return checkAPKRetirementDirectoryLock(ctx, d.source)
}

func (d *apkRetirementDisk) checkHead(ctx context.Context) error {
	if d.catalog == nil || d.head == nil {
		return errors.New("APK retirement original head is absent")
	}
	return checkAPKRetirementFile(ctx, d.catalog.root, "head.log", apkRetirementFile{file: d.head, identity: d.headIdentity, sha: preparationdebt.Digest(d.headRaw)})
}

// Observe the actual retained flock through authenticated procfs. This never
// calls flock again: a lost original lock must not be silently reacquired.
func checkAPKRetirementDirectoryLock(ctx context.Context, directory *pinnedServiceDirectory) error {
	if directory == nil || directory.file == nil {
		return errors.New("APK retirement directory lock is absent")
	}
	info, err := directory.file.Stat()
	if err != nil {
		return err
	}
	mount, err := openRCWireGuardMutexMount(directory.file)
	if err != nil {
		return err
	}
	raw, err := readAPKRemovalProducerStoreLock(ctx, directory.file)
	if err != nil {
		return err
	}
	return validateAPKRemovalProducerStoreLock(raw, os.Getpid(), apkRemovalHostIdentity(info).Inode, mount)
}

func (d *apkRetirementDisk) check(ctx context.Context) error {
	if d == nil || d.owner != d || d.closed || d.failed {
		return errors.New("APK retirement original storage is unavailable")
	}
	if err := d.checkSource(ctx); err != nil {
		return err
	}
	if err := d.checkDirectory(d.parent, filepath.Base(preparationdebt.CatalogRoot), d.catalog); err != nil {
		return err
	}
	if err := checkAPKRetirementDirectoryLock(ctx, d.catalog); err != nil {
		return err
	}
	if err := d.checkDirectory(d.catalog, preparationdebt.EntryName(1), d.entry); err != nil {
		return err
	}
	if err := apkRemovalProducerDirectoryNames(d.catalog, map[string]bool{"catalog.json": true, "head.log": true, preparationdebt.EntryName(1): true}); err != nil {
		return err
	}
	names := map[string]bool{"intent.json": true}
	if d.renamed {
		names["archive"] = true
	}
	if d.commitSHA != "" {
		names["commit.json"] = true
	}
	if err := apkRemovalProducerDirectoryNames(d.entry, names); err != nil {
		return err
	}
	for name, row := range d.records {
		if err := checkAPKRetirementFile(ctx, d.catalog.root, name, row); err != nil {
			return err
		}
	}
	return d.checkHead(ctx)
}

func (d *apkRetirementDisk) close() error {
	if d == nil {
		return nil
	}
	if d.closed {
		return d.closeErr
	}
	d.closed = true
	var result error
	for _, row := range d.records {
		result = errors.Join(result, row.file.Close())
	}
	if d.head != nil {
		result = errors.Join(result, d.head.Close())
	}
	for _, directory := range []*pinnedServiceDirectory{d.entry, d.catalog} {
		if directory != nil {
			result = errors.Join(result, directory.file.Close(), directory.root.Close())
		}
	}
	d.closeErr = result
	return result
}
