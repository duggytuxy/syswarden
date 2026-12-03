//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// This exclusively created root is independent of the archival store. The
// trusted local filesystem excludes unprivileged replacement. This protocol
// does not claim resistance to an offline privileged rollback of all evidence.
const apkRemovalWitnessRoot = "/var/backups/syswarden-apk-removal-witness-v1"
const apkRemovalWitnessHeadName = "head.log"
const apkRemovalWitnessHeadLimit = 64 << 10

// Discovery never creates or repairs witness ancestry. Production construction
// creates only the final directory, exclusively beneath the retained parent,
// after the exact original session and manager intent have been admitted.
func openAPKRemovalWitnessStore(ctx context.Context, host string) (*apkRemovalStore, error) {
	return openAPKRemovalWitnessStoreWithCreation(ctx, host, false)
}

func createAPKRemovalWitnessStore(ctx context.Context, host string) (*apkRemovalStore, error) {
	return openAPKRemovalWitnessStoreWithCreation(ctx, host, true)
}

func openAPKRemovalWitnessStoreWithCreation(ctx context.Context, host string, create bool) (store *apkRemovalStore, result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return nil, errors.New("APK witness requires an exact protected host root")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := &apkRemovalStore{}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
			store = nil
		}
	}()
	current := host
	parts := append([]string{""}, strings.Split(strings.TrimPrefix(apkRemovalWitnessRoot, "/"), "/")...)
	for i, part := range parts {
		if part != "" {
			current = filepath.Join(current, part)
		}
		if create && i == len(parts)-1 {
			parent := s.directories[i-1]
			if err := attestRetainedDirectoryParent(s.paths[i-1], parent, false); err != nil {
				return nil, err
			}
			if err := checkAPKRemovalWitnessFilesystem(parent); err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// mkdir is exclusive: EEXIST, even for an empty private directory,
			// is prior or ambiguous debt and is never silently adopted.
			if err := parent.root.Mkdir(part, 0700); err != nil {
				return nil, errors.Join(errors.New("APK witness fixed root already exists or cannot be exclusively created"), err)
			}
			if err := errors.Join(parent.sync(), attestRetainedDirectoryParent(s.paths[i-1], parent, false)); err != nil {
				return nil, err
			}
		}
		d, err := openExistingPinnedServiceDirectory(current)
		if err != nil {
			return nil, err
		}
		s.paths = append(s.paths, current)
		s.directories = append(s.directories, d)
	}
	if err := checkAPKRemovalWitnessFilesystem(s.directories[3]); err != nil {
		return nil, err
	}
	return s, s.Revalidate(ctx)
}

func checkAPKRemovalWitnessFilesystem(directory *pinnedServiceDirectory) error {
	if directory == nil || directory.file == nil {
		return errors.New("APK witness filesystem custody is absent")
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(int(directory.file.Fd()), &filesystem); err != nil {
		return err
	}
	if filesystem.Type != unix.EXT4_SUPER_MAGIC && filesystem.Type != unix.BTRFS_SUPER_MAGIC {
		return errors.New("APK witness requires supported persistent local durability and flock semantics")
	}
	return nil
}

func (w *apkRemovalWitness) createHead(ctx context.Context) error {
	if w.head != nil || w.journal == nil || w.sequence != 0 || w.transaction == "" {
		return errors.New("APK witness checkpoint creation is one-shot")
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return err
	}
	if err := checkAPKRemovalProducerStoreLock(ctx, w.store); err != nil {
		return err
	}
	if err := apkRemovalProducerDirectoryNames(w.store.directories[3], map[string]bool{w.transaction: true}); err != nil {
		return err
	}
	file, err := w.store.directories[3].root.OpenFile(apkRemovalWitnessHeadName, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	w.head = file
	// The original write descriptor stays held after publication becomes
	// read-only. No writer reopens a name or replaces the checkpoint inode.
	if err := errors.Join(file.Chmod(0400), file.Sync(), w.store.directories[3].sync()); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	w.headIdentity = apkRemovalHostIdentity(info)
	return w.checkHead(ctx)
}

func (w *apkRemovalWitness) check(ctx context.Context) error {
	if w == nil || w.owner != w || ctx == nil || w.closed || w.failed {
		return errors.New("APK witness storage is unavailable or refused")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.store == nil {
		if w.session == nil || w.journal != nil || w.head != nil || w.sequence != 0 || w.transaction != "" || len(w.headRaw) != 0 || len(w.challenges) != 0 {
			return errors.New("APK witness unpublished phase lost its original session")
		}
		return nil
	}
	if err := checkAPKRemovalProducerStoreLock(ctx, w.store); err != nil {
		return err
	}
	if w.journal == nil {
		if w.head != nil || w.sequence != 0 || len(w.headRaw) != 0 || w.transaction != "" {
			return errors.New("APK witness empty phase differs from retained ownership")
		}
		return apkRemovalProducerDirectoryNames(w.store.directories[3], map[string]bool{})
	}
	if err := w.checkStorage(ctx); err != nil {
		return err
	}
	if uint64(len(w.journal.leaves)) != w.sequence {
		return errors.New("APK witness retained receipt count differs from its committed tail")
	}
	heads, err := decodeAPKRemovalWitnessHeads(w.headRaw)
	if err != nil || uint64(len(heads)) != w.sequence {
		return errors.Join(errors.New("APK witness checkpoint count differs from its committed tail"), err)
	}
	previous := ""
	for i, head := range heads {
		sequence := uint64(i + 1)
		leaf, exists := w.journal.leaves[apkRemovalWitnessReceiptName(sequence)]
		if !exists || head.Transaction != w.transaction || head.Sequence != sequence || head.PreviousSHA256 != previous || head.ReceiptSHA256 != leaf.sha256 {
			return errors.New("APK witness checkpoint and immutable receipt chain differ")
		}
		previous = head.ReceiptSHA256
	}
	if previous != w.tail {
		return errors.New("APK witness tail was truncated or replaced")
	}
	return w.checkHead(ctx)
}

func (w *apkRemovalWitness) checkStorage(ctx context.Context) error {
	if err := w.store.Revalidate(ctx); err != nil {
		return err
	}
	if err := apkRemovalProducerDirectoryNames(w.store.directories[3], map[string]bool{w.transaction: true, apkRemovalWitnessHeadName: true}); err != nil {
		return err
	}
	if err := w.journal.checkDirectories(ctx); err != nil {
		return err
	}
	names := map[string]bool{}
	for name := range w.journal.leaves {
		names[name] = true
	}
	if err := apkRemovalProducerDirectoryNames(w.journal.directory, names); err != nil {
		return err
	}
	for name := range w.journal.leaves {
		if err := w.journal.checkLeaf(ctx, name); err != nil {
			return err
		}
	}
	if err := w.checkHead(ctx); err != nil {
		return err
	}
	for name, leaf := range w.journal.leaves {
		named, err := w.journal.directory.root.Lstat(name)
		if err != nil || apkRemovalHostIdentity(named) != leaf.identity {
			return errors.Join(errors.New("APK witness receipt name changed during the final sweep"), err)
		}
	}
	return checkAPKRemovalProducerStoreLock(ctx, w.store)
}

func (w *apkRemovalWitness) checkHead(ctx context.Context) error {
	if ctx == nil || w.head == nil || len(w.headRaw) > apkRemovalWitnessHeadLimit {
		return errors.New("APK witness original checkpoint custody is absent")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := w.head.Stat()
	named, namedErr := w.store.directories[3].root.Lstat(apkRemovalWitnessHeadName)
	if err != nil || namedErr != nil || apkRemovalHostIdentity(before) != w.headIdentity || apkRemovalHostIdentity(named) != w.headIdentity || w.headIdentity.Mode != syscall.S_IFREG|0400 || w.headIdentity.Links != 1 || int64(w.headIdentity.UID) != int64(os.Geteuid()) || int64(w.headIdentity.GID) != int64(os.Getegid()) || w.headIdentity.Size != int64(len(w.headRaw)) {
		return errors.Join(errors.New("APK witness original checkpoint inode or metadata changed"), err, namedErr)
	}
	raw, err := io.ReadAll(io.NewSectionReader(w.head, 0, w.headIdentity.Size))
	if err != nil || !bytes.Equal(raw, w.headRaw) {
		return errors.Join(errors.New("APK witness committed checkpoint bytes changed"), err)
	}
	after, err := w.head.Stat()
	finalName, finalErr := w.store.directories[3].root.Lstat(apkRemovalWitnessHeadName)
	if err != nil || finalErr != nil || apkRemovalHostIdentity(after) != w.headIdentity || apkRemovalHostIdentity(finalName) != w.headIdentity {
		return errors.Join(errors.New("APK witness checkpoint changed during reading"), err, finalErr)
	}
	return w.store.Revalidate(ctx)
}

func (w *apkRemovalWitness) publishReceipt(ctx context.Context, receipt apkRemovalWitnessReceipt, raw []byte, terminal bool) error {
	if err := w.check(ctx); err != nil {
		return err
	}
	if err := w.checkPeer(ctx, terminal); err != nil {
		return err
	}
	d := w.journal.directory
	name := apkRemovalWitnessReceiptName(receipt.Sequence)
	pending := "." + name + ".pending"
	file, err := d.root.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	n, writeErr := file.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Chmod(0400), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := w.journal.checkDirectories(ctx); err != nil {
		return err
	}
	if err := checkAPKRemovalProducerStoreLock(ctx, w.store); err != nil {
		return err
	}
	if err := w.checkPeer(ctx, terminal); err != nil {
		return err
	}
	if err := unix.Renameat2(d.fd, pending, d.fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	// Receipt data and its durable directory entry precede the independent
	// checkpoint. A crash between these writes leaves an uncommitted extra
	// receipt, which discovery refuses rather than silently adopting.
	if err := d.sync(); err != nil {
		return err
	}
	if err := w.journal.capture(name, apkTransitionDigest(raw), apkRemovalWitnessPacketLimit); err != nil {
		return err
	}
	if err := w.checkStorage(ctx); err != nil {
		return err
	}
	if err := w.checkPeer(ctx, terminal); err != nil {
		return err
	}
	head := apkRemovalWitnessHead{Schema: apkRemovalWitnessHeadSchema, Transaction: w.transaction, Sequence: receipt.Sequence, PreviousSHA256: receipt.PreviousSHA256, ReceiptSHA256: apkTransitionDigest(raw)}
	checkpoint, err := apkExecutionJSON(head)
	if err != nil || len(checkpoint)+len(w.headRaw) > apkRemovalWitnessHeadLimit {
		return errors.Join(errors.New("APK witness checkpoint log exceeds its fixed bound"), err)
	}
	if err := w.checkHead(ctx); err != nil {
		return err
	}
	// One exact positioned write appends only after the previously verified
	// bytes. Short writes remain explicit partial-checkpoint debt. No truncation,
	// retry, name replacement or rollback is performed by this writer.
	n, err = w.head.WriteAt(checkpoint, int64(len(w.headRaw)))
	if err != nil || n != len(checkpoint) {
		return errors.Join(errors.New("APK witness checkpoint append is incomplete"), err, io.ErrShortWrite)
	}
	if err := w.head.Sync(); err != nil {
		return err
	}
	w.headRaw = append(w.headRaw, checkpoint...)
	info, err := w.head.Stat()
	if err != nil {
		return err
	}
	after := apkRemovalHostIdentity(info)
	before := w.headIdentity
	// Only size and timestamps may change on this original held inode.
	after.Size, after.ModifiedSec, after.ModifiedNS, after.ChangedSec, after.ChangedNS = before.Size, before.ModifiedSec, before.ModifiedNS, before.ChangedSec, before.ChangedNS
	if after != before {
		return errors.New("APK witness checkpoint ownership changed while appending")
	}
	w.headIdentity = apkRemovalHostIdentity(info)
	if err := w.checkHead(ctx); err != nil {
		return err
	}
	return w.journal.checkLeaf(ctx, name)
}

func decodeAPKRemovalWitnessHeads(raw []byte) ([]apkRemovalWitnessHead, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > apkRemovalWitnessHeadLimit || raw[len(raw)-1] != '\n' || bytes.ContainsAny(raw, "\x00\r") {
		return nil, errors.New("APK witness checkpoint has a partial or oversized tail")
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > apkRemovalWitnessMaximumRecords {
		return nil, errors.New("APK witness checkpoint exceeds the bounded sequence")
	}
	var heads []apkRemovalWitnessHead
	previous := ""
	transaction := ""
	for i, line := range lines {
		var head apkRemovalWitnessHead
		if err := decodeAPKTransitionJSON(append(bytes.Clone(line), '\n'), &head); err != nil {
			return nil, err
		}
		canonical, err := apkExecutionJSON(head)
		if err != nil || !bytes.Equal(canonical, append(bytes.Clone(line), '\n')) || head.Schema != apkRemovalWitnessHeadSchema || !validAPKRemovalWitnessTransaction(head.Transaction) || head.Sequence != uint64(i+1) || head.PreviousSHA256 != previous || !validSHA256(head.ReceiptSHA256) || i > 0 && head.Transaction != transaction {
			return nil, errors.Join(errors.New("APK witness checkpoint chain is noncanonical, repeated or reordered"), err)
		}
		transaction, previous = head.Transaction, head.ReceiptSHA256
		heads = append(heads, head)
	}
	return heads, nil
}

func validAPKRemovalWitnessTransaction(transaction string) bool {
	return strings.HasPrefix(transaction, "attempt-") && validSHA256(strings.TrimPrefix(transaction, "attempt-"))
}
