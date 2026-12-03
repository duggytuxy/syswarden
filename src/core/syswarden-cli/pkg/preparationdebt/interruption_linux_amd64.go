//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

const (
	InterruptionIntentActive     = "intent-linked-active"
	InterruptionIntentArchived   = "intent-linked-archived"
	InterruptionCommitRecordOnly = "commit-record-only"
	InterruptionCommitLinked     = "commit-linked"
)

type InterruptionPath struct {
	Path     string
	Identity Identity
}

type InterruptionFile struct {
	Path     string
	Identity Identity
	SHA256   string
}

type InterruptionGate struct {
	Path     string
	Identity Identity
	Content  []byte
}

// InterruptionReview describes an exact first-entry v3 catalog snapshot. A
// linked commit proves the recorded terminal restoration and archive. None of
// these stages establish writer acknowledgment, family death or live custody.
type InterruptionReview struct {
	Stage, IntentSHA256, CommitSHA256, ScopeSHA256, Transaction, OriginalBootID string
	ActivePresent, GatePresent, ProtocolPresent                                 bool
	CatalogIdentity, ArchiveIdentity, HeadIdentity                              Identity
	HeadRaw, NextHeadRaw                                                        []byte
	Gate                                                                        InterruptionGate
	GateParents, LockParents                                                    []InterruptionPath
	Lock                                                                        Identity
	World, Database                                                             InterruptionFile
	Images                                                                      []InterruptionFile
}

// InspectInterruption borrows no live authority. The caller selects the commit
// digest if commit.json exists, or the intent digest before that point.
// A torn head, unsupported profile or unverifiable namespace yields no review.
func InspectInterruption(ctx context.Context, host, recordSHA256 string) (*InterruptionReview, error) {
	return inspectInterruption(ctx, host, recordSHA256, nil, 0, 0)
}

// InspectHeldInterruption verifies the caller's original catalog descriptor
// against the protected named catalog at both ends. The caller independently
// holds its catalog and source flocks throughout and must verify those locks
// and all live prerequisites before any separate mutation.
func InspectHeldInterruption(ctx context.Context, host string, originalCatalog *os.File, recordSHA256 string) (*InterruptionReview, error) {
	if originalCatalog == nil {
		return nil, errors.New("APK interruption inspection requires the retained catalog descriptor")
	}
	return inspectInterruption(ctx, host, recordSHA256, originalCatalog, 0, 0)
}

func inspectInterruption(ctx context.Context, host, digest string, held *os.File, uid, gid uint32) (review *InterruptionReview, result error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || !hashPattern.MatchString(digest) {
		return nil, errors.New("APK interruption inspection requires an exact host and retirement record digest")
	}
	r := &reader{ctx: ctx, uid: uid, gid: gid}
	defer func() {
		result = errors.Join(result, r.finish())
		if result != nil {
			review = nil
		}
	}()
	root, err := r.openHost(host)
	if err != nil {
		return nil, err
	}
	parent := root
	for _, name := range []string{"var", "backups"} {
		parent, err = r.openDirectory(parent, name, 0)
		if err != nil {
			return nil, err
		}
	}
	catalog, err := r.openDirectory(parent, filepath.Base(CatalogRoot), 0700)
	if err != nil {
		return nil, err
	}
	if held == nil {
		if err := syscall.Flock(int(catalog.file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			return nil, errors.Join(errors.New("APK interruption catalog is busy"), err)
		}
	} else {
		verify := func() error {
			id, err := identity(held)
			if err != nil || id != catalog.identity {
				return errors.Join(errors.New("APK interruption retained catalog descriptor differs"), err)
			}
			return nil
		}
		r.checks = append(r.checks, verify)
		if err := verify(); err != nil {
			return nil, err
		}
	}
	review, err = r.interruptionEntry(catalog, parent, digest, held != nil)
	if err != nil {
		return nil, err
	}
	review.GatePresent, err = r.interruptionPathPresent(root, []string{"etc", "apk", "commit_hooks.d", filepath.Base(firstHookGate)})
	if err != nil {
		return nil, err
	}
	review.ProtocolPresent, err = r.interruptionPathPresent(root, []string{"run", filepath.Base(firstHookRoot)})
	return review, err
}

// Record only the existence of the final component. A foreign link or directory
// at the gate or protocol name is visible as residue without following it.
func (r *reader) interruptionPathPresent(d *directory, parts []string) (bool, error) {
	for i, name := range parts {
		if i == len(parts)-1 {
			return r.interruptionNamePresent(d, name)
		}
		next, err := r.openDirectory(d, name, 0)
		if errors.Is(err, os.ErrNotExist) {
			parent := d
			r.checks = append(r.checks, func() error { return absent(parent.root, name) })
			return false, nil
		}
		if err != nil {
			return false, err
		}
		d = next
	}
	return false, errors.New("APK interruption path is empty")
}

func (r *reader) interruptionNamePresent(d *directory, name string) (bool, error) {
	before, err := namedIdentity(d.root, name)
	if errors.Is(err, os.ErrNotExist) {
		r.checks = append(r.checks, func() error { return absent(d.root, name) })
		return false, nil
	}
	if err != nil {
		return false, err
	}
	r.checks = append(r.checks, func() error {
		after, err := namedIdentity(d.root, name)
		if err != nil || after != before {
			return errors.Join(errors.New("APK interruption named object changed"), err)
		}
		return nil
	})
	return true, nil
}

func (r *reader) interruptionEntry(catalog, parent *directory, selector string, held bool) (*InterruptionReview, error) {
	entryName := EntryName(1)
	if err := r.names(catalog, []string{"catalog.json", "head.log", entryName}); err != nil {
		return nil, err
	}
	headerRaw, _, err := r.read(catalog, "catalog.json", RecordLimit)
	if err != nil {
		return nil, err
	}
	var header Catalog
	if err := canonical(headerRaw, &header); err != nil {
		return nil, err
	}
	if header.Schema != CatalogSchema || header.Capacity != MaximumEntries || header.Directory != anchor(catalog.identity) || !transactionPattern.MatchString(header.FirstTransaction) {
		return nil, errors.New("APK interruption catalog differs from its original directory or first transaction")
	}
	entry, err := r.openDirectory(catalog, entryName, 0700)
	if err != nil {
		return nil, err
	}
	intentRaw, _, err := r.read(entry, "intent.json", RecordLimit)
	if err != nil {
		return nil, err
	}
	var intent Intent
	if err := canonical(intentRaw, &intent); err != nil {
		return nil, err
	}
	if intent.Schema != EmptyRepositoriesIntentSchema || intent.Entry != 1 || intent.PrefixCount != 0 || intent.PreviousCommitSHA256 != "" || intent.CatalogSHA256 != Digest(headerRaw) || intent.Archive != entryName+"/archive" || intent.Transaction != header.FirstTransaction || !hashPattern.MatchString(intent.ScopeSHA256) || !hashPattern.MatchString(intent.HeadSHA256) || !hashPattern.MatchString(intent.TerminalReceiptSHA256) {
		return nil, errors.New("APK interruption intent differs from the exact first v3 entry")
	}
	review := &InterruptionReview{IntentSHA256: Digest(intentRaw), ScopeSHA256: intent.ScopeSHA256, Transaction: intent.Transaction, CatalogIdentity: catalog.identity}
	review.HeadRaw, review.HeadIdentity, err = r.read(catalog, "head.log", HeadLimit)
	if err != nil {
		return nil, err
	}
	firstRow, err := CanonicalBytes(Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: review.IntentSHA256})
	if err != nil || !bytes.HasPrefix(review.HeadRaw, firstRow) {
		return nil, errors.Join(errors.New("APK interruption head lacks the exact first intent row"), err)
	}
	review.ActivePresent, err = r.interruptionNamePresent(parent, filepath.Base(ActiveRoot))
	if err != nil {
		return nil, err
	}
	archived, err := r.interruptionNamePresent(entry, "archive")
	if err != nil || archived == review.ActivePresent {
		return nil, errors.Join(errors.New("APK interruption requires exactly one original journal location"), err)
	}
	committed, err := r.interruptionNamePresent(entry, "commit.json")
	if err != nil || committed && !archived {
		return nil, errors.Join(errors.New("APK interruption commit precedes archival"), err)
	}
	names := []string{"intent.json"}
	sourceParent, sourceName := parent, filepath.Base(ActiveRoot)
	if archived {
		names = append(names, "archive")
		sourceParent, sourceName = entry, "archive"
	}
	if committed {
		names = append(names, "commit.json")
	}
	if err := r.names(entry, names); err != nil {
		return nil, err
	}
	source, err := r.openDirectory(sourceParent, sourceName, 0700)
	if err != nil {
		return nil, err
	}
	if !held {
		if err := syscall.Flock(int(source.file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			return nil, errors.Join(errors.New("APK interruption journal is busy"), err)
		}
	}
	review.ArchiveIdentity = source.identity
	original := source.identity
	review.Stage = InterruptionIntentActive
	if archived {
		// The original storage writer permits only ctime to change on rename.
		original.ChangedSec, original.ChangedNS = intent.SourceRoot.ChangedSec, intent.SourceRoot.ChangedNS
		review.Stage = InterruptionIntentArchived
	}
	if original != intent.SourceRoot {
		return nil, errors.New("APK interruption journal differs from its original root")
	}
	tail := review.HeadRaw[len(firstRow):]
	if committed {
		commitRaw, _, err := r.read(entry, "commit.json", RecordLimit)
		if err != nil {
			return nil, err
		}
		expected := Commit{Schema: EmptyRepositoriesCommitSchema, Entry: 1, IntentSHA256: review.IntentSHA256, ArchiveRoot: source.identity, Outcome: FirstHookOutcome, TerminalReceiptSHA256: intent.TerminalReceiptSHA256, NativeResume: true}
		want, err := CanonicalBytes(expected)
		if err != nil || !bytes.Equal(commitRaw, want) {
			return nil, errors.Join(errors.New("APK interruption commit differs from the immutable terminal archive"), err)
		}
		review.CommitSHA256 = Digest(commitRaw)
		next, err := CanonicalBytes(Head{Schema: HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: Digest(firstRow), RecordSHA256: review.CommitSHA256})
		if err != nil {
			return nil, err
		}
		switch {
		case len(tail) == 0:
			review.Stage, review.NextHeadRaw = InterruptionCommitRecordOnly, next
		case bytes.Equal(tail, next):
			review.Stage = InterruptionCommitLinked
		default:
			return nil, errors.New("APK interruption commit head is partial, detached or extended")
		}
		if review.CommitSHA256 != selector {
			return nil, errors.New("APK interruption commit differs from the selected digest")
		}
	} else if review.IntentSHA256 != selector || len(tail) != 0 {
		return nil, errors.New("APK interruption pending intent digest or head differs")
	}
	receipts, err := r.archive(source, intent)
	if err != nil {
		return nil, err
	}
	if err := review.captureValidatedReceipts(receipts); err != nil {
		return nil, err
	}
	return review, nil
}

// The caller has already verified the complete v3 journal, including the
// exact operation, sequence, scope, held plan, and all restored image tuples.
func (v *InterruptionReview) captureValidatedReceipts(receipts [][]byte) error {
	var first, held firstHookReceipt
	if err := errors.Join(json.Unmarshal(receipts[0], &first), json.Unmarshal(receipts[8], &held)); err != nil {
		return err
	}
	var scope firstHookScope
	if err := json.Unmarshal(first.Request.Scope, &scope); err != nil {
		return err
	}
	v.OriginalBootID = scope.BootID
	v.World = InterruptionFile{scope.World.Path, scope.World.Identity, scope.World.SHA256}
	v.Database = InterruptionFile{scope.Database.Path, scope.Database.Identity, scope.Database.SHA256}
	plan := held.Request.FirstHookHeld.Binding.Plan
	v.Gate = InterruptionGate{plan.Gate.Path, plan.Gate.Identity, plan.Gate.Content}
	for _, e := range plan.Hooks.Entries {
		switch e.Path {
		case ".", "etc", "etc/apk", "etc/apk/commit_hooks.d":
			v.GateParents = append(v.GateParents, InterruptionPath{e.Path, e.Identity})
		}
	}
	v.Lock = plan.Lock.Lock
	for _, e := range plan.Lock.Parents {
		v.LockParents = append(v.LockParents, InterruptionPath{e.Path, e.Identity})
	}
	for i, image := range scope.Images {
		var restored firstHookReceipt
		if err := json.Unmarshal(receipts[14-2*i], &restored); err != nil {
			return err
		}
		actual := restored.Request.Image
		v.Images = append(v.Images, InterruptionFile{image.Path, actual.Identity, actual.SHA256})
	}
	return nil
}
