//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const unregisteredLauncherRoot = "var/backups/syswarden-unregistered-launchers-v1"

type unregisteredLauncherRetirementReceipt struct {
	Schema     string                 `json:"schema"`
	PlanSHA256 string                 `json:"plan_sha256"`
	Aliases    [2]apkLauncherEvidence `json:"retained_aliases"`
}

func openUnregisteredLauncherStore(o *unregisteredLauncherObservation, create bool) (_ *pinnedServiceDirectory, result error) {
	if o == nil || o.closed {
		return nil, errors.New("unregistered launcher observation is unavailable")
	}
	if create {
		parent, err := openOrCreateRetirementBackupParent(filepath.Join(o.host, "var/backups"))
		if err != nil {
			return nil, err
		}
		mkdirErr := parent.root.Mkdir("syswarden-unregistered-launchers-v1", 0700)
		if errors.Is(mkdirErr, os.ErrExist) {
			mkdirErr = nil
		}
		if err := errors.Join(mkdirErr, parent.sync(), closeAPKExecutionDirectory(parent)); err != nil {
			return nil, err
		}
	}
	if err := o.aliases.pinParent("var/backups", false); err != nil {
		return nil, err
	}
	if err := o.aliases.pinParent(unregisteredLauncherRoot, true); err != nil {
		return nil, err
	}
	return openExistingPinnedServiceDirectory(filepath.Join(o.host, unregisteredLauncherRoot))
}

func readUnregisteredLauncherPlan(saved *pinnedServiceDirectory, digest string) (UnregisteredLauncherRetirementPlan, []byte, error) {
	var plan UnregisteredLauncherRetirementPlan
	raw, err := readAPKTransitionBytes(saved, "plan.json", 64<<10)
	if err != nil || !validSHA256(digest) || apkTransitionDigest(raw) != digest || decodeAPKTransitionJSON(raw, &plan) != nil || plan.Schema != unregisteredLauncherSchema {
		return plan, nil, errors.Join(errors.New("unregistered launcher recovery plan is incomplete or changed"), err)
	}
	return plan, raw, nil
}

func compareUnregisteredLauncherBaseline(o *unregisteredLauncherObservation, original UnregisteredLauncherRetirementPlan) error {
	current, err := o.inspect()
	if err != nil {
		return err
	}
	for index, alias := range original.Aliases {
		if alias.Path != apkLauncherPaths[index] {
			return errors.New("unregistered launcher plan selects an unsupported path")
		}
		if alias.Absent {
			want := apkTransitionHostEntry{Path: alias.Path, Absent: true}
			if !reflect.DeepEqual(alias, want) || !current.Aliases[index].Absent {
				return errors.New("an originally absent unregistered alias appeared")
			}
		} else if alias.Identity.Mode&syscall.S_IFMT != syscall.S_IFLNK || alias.Identity.Links != 1 ||
			int64(alias.Identity.UID) != int64(os.Geteuid()) || int64(alias.Identity.GID) != int64(os.Getegid()) ||
			alias.LinkTarget != apkLauncherTargets[index] || len(alias.Content) != 0 {
			return errors.New("unregistered launcher review has unsafe original link metadata")
		}
	}
	if o.retained {
		// A whole-directory rename changes only its ctime. Preserve all other
		// original inode metadata and every original leaf, including timestamps.
		root := current.Payload["."]
		root.Identity.ChangedSec = original.Payload["."].Identity.ChangedSec
		root.Identity.ChangedNS = original.Payload["."].Identity.ChangedNS
		current.Payload["."] = root
	}
	current.Aliases = original.Aliases
	if !reflect.DeepEqual(current, original) {
		return errors.New("unregistered launcher native state, payload or ancestry changed since review")
	}
	return nil
}

func sameMovedUnregisteredAlias(original, current apkLauncherEvidence) bool {
	left, right := original.Identity, current.Identity
	// rename changes ctime; every other inode field and the exact link text
	// must remain original. No file copy or recreated symlink can satisfy this.
	left.ChangedSec, left.ChangedNS = 0, 0
	right.ChangedSec, right.ChangedNS = 0, 0
	return !original.Absent && !current.Absent && left == right && original.LinkTarget == current.LinkTarget &&
		original.ContentSHA256 == "" && current.ContentSHA256 == ""
}

func observeUnregisteredAliasRetirement(o *unregisteredLauncherObservation, saved *pinnedServiceDirectory, plan UnregisteredLauncherRetirementPlan) ([2]apkLauncherEvidence, [2]bool, error) {
	var retained [2]apkLauncherEvidence
	var pending [2]bool
	entries, err := readBoundedSharedRemovalEntries(saved.root)
	if err != nil || len(entries) > 4 {
		return retained, pending, errors.Join(errors.New("unregistered launcher recovery inventory is excessive"), err)
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "plan.json", "terminal.json", "alias-0", "alias-1":
		default:
			return retained, pending, errors.New("unregistered launcher recovery has an unknown entry")
		}
	}
	if err := compareUnregisteredLauncherBaseline(o, plan); err != nil {
		return retained, pending, err
	}
	for index, original := range plan.Aliases {
		live, err := readAPKLauncherEntry(o.aliases.anchor, original.Path)
		if err != nil {
			return retained, pending, err
		}
		archived, err := readAPKLauncherEntry(saved.root, "alias-"+strconv.Itoa(index))
		if err != nil {
			return retained, pending, err
		}
		retained[index] = apkLauncherEntryEvidence(archived)
		if original.Absent {
			if !live.Absent || !archived.Absent {
				return retained, pending, errors.New("unexpected unregistered launcher appeared")
			}
			continue
		}
		if archived.Absent {
			if !reflect.DeepEqual(live, original) {
				return retained, pending, errors.New("unregistered alias changed before private retention")
			}
			pending[index] = true
		} else if !live.Absent || !sameMovedUnregisteredAlias(apkLauncherEntryEvidence(original), retained[index]) {
			return retained, pending, errors.New("unregistered alias retention is ambiguous")
		}
	}
	return retained, pending, nil
}

// The exact reviewed digest authorizes only retention of the two selected
// aliases. prepare and guard retain the separate managed-runtime removal
// boundary. Native registration stays locked and unchanged throughout.
func applyUnregisteredLauncherRetention(ctx context.Context, host, digest string, expected map[string]string, prepare, guard func() error, rename serviceArtifactRename) (_ unregisteredLauncherRetirementReceipt, result error) {
	var receipt unregisteredLauncherRetirementReceipt
	if !validSHA256(digest) || prepare == nil || guard == nil || rename == nil {
		return receipt, errors.New("unregistered launcher retention requires exact review and removal guards")
	}
	o, err := openUnregisteredLauncherObservation(ctx, host, expected)
	if err != nil {
		return receipt, err
	}
	defer func() { result = errors.Join(result, o.Close()) }()
	storePath := filepath.Join(host, unregisteredLauncherRoot)
	var store *pinnedServiceDirectory
	var plan UnregisteredLauncherRetirementPlan
	savedPath := filepath.Join(storePath, digest)
	saved, openErr := openExistingPinnedServiceDirectory(savedPath)
	if openErr == nil {
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(saved)) }()
		store, err = openUnregisteredLauncherStore(o, false)
		if err != nil {
			return receipt, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(store)) }()
		plan, _, err = readUnregisteredLauncherPlan(saved, digest)
		if errors.Is(err, os.ErrNotExist) {
			// No alias can move before the complete plan exists. Resume only an
			// empty private generation whose original digest still matches all
			// current inputs, without any claimed terminal publication.
			var raw []byte
			raw, err = inspectUnpublishedLauncherGeneration(o, store, saved, digest)
			if err == nil {
				plan = o.plan
				err = writeAPKTransitionBytes(saved, "plan.json", raw)
			}
		}
		if err != nil {
			return receipt, err
		}
	} else if errors.Is(openErr, os.ErrNotExist) {
		plan = o.plan
		raw, err := apkExecutionJSON(plan)
		if err != nil || apkTransitionDigest(raw) != digest {
			return receipt, errors.Join(errors.New("unregistered launcher inventory differs from review"), err)
		}
		store, err = openUnregisteredLauncherStore(o, true)
		if err != nil {
			return receipt, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(store)) }()
		if err := errors.Join(attestUnregisteredLauncherGeneration(store, digest), requireUnpublishedLauncherStore(store)); err != nil {
			return receipt, err
		}
		if err := store.root.Mkdir(digest, 0700); err != nil {
			return receipt, err
		}
		saved, err = openExistingPinnedServiceDirectory(savedPath)
		if err != nil {
			return receipt, err
		}
		defer func() { result = errors.Join(result, closeAPKExecutionDirectory(saved)) }()
		if err := errors.Join(writeAPKTransitionBytes(saved, "plan.json", raw), store.sync()); err != nil {
			return receipt, err
		}
	} else {
		return receipt, openErr
	}
	if err != nil {
		return receipt, err
	}
	if err := attestUnregisteredLauncherGeneration(store, digest); err != nil {
		return receipt, err
	}
	// A previous different generation is never overwritten or adopted.
	pointer := []byte(digest + "\n")
	if current, err := readAPKTransitionBytes(store, "current", 65); err == nil {
		if !bytes.Equal(current, pointer) {
			return receipt, errors.New("another unregistered launcher retirement remains recorded")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return receipt, err
	}
	if err := o.aliases.pinParent(unregisteredLauncherRoot+"/"+digest, true); err != nil {
		return receipt, err
	}
	aliases, pending, err := observeUnregisteredAliasRetirement(o, saved, plan)
	if err != nil {
		return receipt, err
	}
	if raw, err := readAPKTransitionBytes(saved, "terminal.json", 64<<10); err == nil {
		if decodeAPKTransitionJSON(raw, &receipt) != nil || receipt.Schema != unregisteredLauncherSchema ||
			receipt.PlanSHA256 != digest || receipt.Aliases != aliases || pending[0] || pending[1] {
			return receipt, errors.New("completed unregistered launcher retention changed")
		}
		// A retry cannot stop a newly started runtime using an old approval.
		if err := guard(); err != nil {
			return receipt, err
		}
		return receipt, writeAPKTerminalExact(store, "current", pointer)
	} else if !errors.Is(err, os.ErrNotExist) {
		return receipt, err
	}
	if err := prepare(); err != nil {
		return receipt, err
	}
	for index := range plan.Aliases {
		if err := errors.Join(guard(), attestRetainedDirectoryParent(savedPath, saved, false), attestRetainedDirectoryParent(storePath, store, false)); err != nil {
			return receipt, err
		}
		_, pending, err := observeUnregisteredAliasRetirement(o, saved, plan)
		if err != nil {
			return receipt, err
		}
		if !pending[index] {
			continue
		}
		if err := retainUnregisteredAlias(o, saved, index, plan.Aliases[index], rename); err != nil {
			return receipt, err
		}
		if err := errors.Join(saved.sync(), syncUnregisteredLauncherParent(o.aliases.aliases)); err != nil {
			return receipt, err
		}
	}
	aliases, pending, err = observeUnregisteredAliasRetirement(o, saved, plan)
	if err != nil || pending[0] || pending[1] {
		return receipt, errors.Join(errors.New("unregistered launcher retention is incomplete"), err)
	}
	receipt = unregisteredLauncherRetirementReceipt{unregisteredLauncherSchema, digest, aliases}
	raw, err := apkExecutionJSON(receipt)
	if err != nil {
		return receipt, err
	}
	if err := guard(); err != nil {
		return receipt, err
	}
	if err := writeAPKTerminalExact(saved, "terminal.json", raw); err != nil {
		return receipt, err
	}
	if err := writeAPKTerminalExact(store, "current", pointer); err != nil {
		return receipt, err
	}
	return receipt, guard()
}

func syncUnregisteredLauncherParent(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func retainUnregisteredAlias(o *unregisteredLauncherObservation, saved *pinnedServiceDirectory, index int, original apkTransitionHostEntry, rename serviceArtifactRename) (result error) {
	parent, err := o.aliases.aliases.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	liveName, savedName := filepath.Base(apkLauncherPaths[index]), "alias-"+strconv.Itoa(index)
	if err := rename(int(parent.Fd()), liveName, saved.fd, savedName, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	archived, readErr := readAPKLauncherEntry(saved.root, savedName)
	if readErr == nil && sameMovedUnregisteredAlias(apkLauncherEntryEvidence(original), apkLauncherEntryEvidence(archived)) {
		return errors.Join(parent.Sync(), saved.sync())
	}
	// A different inode may have won the source-name race. Restore that exact
	// retained object only into an absent original name; never overwrite a new
	// administrator entry. Failure leaves both evidence and originals intact.
	if err := o.aliases.checkParents(); err != nil {
		return errors.Join(errors.New("unregistered alias changed during retention; private recovery is required"), readErr, err)
	}
	restoreErr := rename(saved.fd, savedName, int(parent.Fd()), liveName, unix.RENAME_NOREPLACE)
	return errors.Join(errors.New("unregistered alias changed during retention; approval was not consumed successfully"), readErr, restoreErr, parent.Sync(), saved.sync())
}

// A terminal record authorizes only this exact retained payload's standalone
// cleanup. It cannot bypass a native journal or registration. Later unrelated
// package updates may change the database, but the independent observer must
// still establish absence of all product registrations and native file owners.
func attestUnregisteredLauncherRetirementAt(ctx context.Context, host string, expected map[string]string) (result error) {
	o, err := openUnregisteredLauncherObservationMode(ctx, host, expected, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, o.Close()) }()
	store, err := openUnregisteredLauncherStore(o, false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(store)) }()
	pointer, err := readAPKTransitionBytes(store, "current", 65)
	if err != nil || len(pointer) != 65 || pointer[64] != '\n' || !validSHA256(string(pointer[:64])) {
		return errors.Join(errors.New("unregistered launcher retirement reference is unavailable"), err)
	}
	digest := string(pointer[:64])
	if err := o.aliases.pinParent(unregisteredLauncherRoot+"/"+digest, true); err != nil {
		return err
	}
	saved, err := openExistingPinnedServiceDirectory(filepath.Join(host, unregisteredLauncherRoot, digest))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(saved)) }()
	plan, _, err := readUnregisteredLauncherPlan(saved, digest)
	if err != nil {
		return err
	}
	plan.DatabaseSHA256 = o.plan.DatabaseSHA256
	aliases, pending, err := observeUnregisteredAliasRetirement(o, saved, plan)
	if err != nil || pending[0] || pending[1] {
		return errors.Join(errors.New("unregistered launcher retirement has not completed"), err)
	}
	raw, err := readAPKTransitionBytes(saved, "terminal.json", 64<<10)
	var receipt unregisteredLauncherRetirementReceipt
	if err != nil || decodeAPKTransitionJSON(raw, &receipt) != nil || receipt.Schema != unregisteredLauncherSchema ||
		receipt.PlanSHA256 != digest || receipt.Aliases != aliases {
		return errors.Join(errors.New("unregistered launcher retirement receipt changed"), err)
	}
	return errors.Join(o.Revalidate(), attestRetainedDirectoryParent(filepath.Join(host, unregisteredLauncherRoot, digest), saved, false))
}

func attestUnregisteredLauncherGeneration(store *pinnedServiceDirectory, digest string) error {
	entries, err := readBoundedSharedRemovalEntries(store.root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "current" && entry.Name() != digest {
			return errors.New("another unregistered launcher recovery inventory exists; resume only its original reviewed digest")
		}
	}
	return nil
}

// A current reference claims a completed publication. It must never be adopted
// to authorize a missing preparation, including when its digest looks correct.
func requireUnpublishedLauncherStore(store *pinnedServiceDirectory) error {
	if _, err := store.root.Lstat("current"); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("unregistered launcher completion reference requires its original complete preparation"), err)
	}
	return nil
}

func inspectUnpublishedLauncherGeneration(o *unregisteredLauncherObservation, store, saved *pinnedServiceDirectory, digest string) ([]byte, error) {
	if err := errors.Join(attestUnregisteredLauncherGeneration(store, digest), requireUnpublishedLauncherStore(store)); err != nil {
		return nil, err
	}
	entries, err := readBoundedSharedRemovalEntries(saved.root)
	if err != nil || len(entries) != 0 {
		return nil, errors.Join(errors.New("unpublished launcher preparation contains unresolved retained evidence"), err)
	}
	raw, err := apkExecutionJSON(o.plan)
	if err != nil || apkTransitionDigest(raw) != digest {
		return nil, errors.Join(errors.New("unpublished launcher preparation no longer matches its original review"), err)
	}
	if err := errors.Join(o.Revalidate(),
		attestRetainedDirectoryParent(filepath.Join(o.host, unregisteredLauncherRoot), store, false),
		attestRetainedDirectoryParent(filepath.Join(o.host, unregisteredLauncherRoot, digest), saved, false)); err != nil {
		return nil, err
	}
	return raw, nil
}
