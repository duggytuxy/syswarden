//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Recovery retains every original leaf, including non-hashed directory and
// socket entries. Phase records are admitted only by the operation that writes
// them. A final sweep checks names again after hashing the complete inventory.
type apkRecoveryJournalLeaf struct {
	file     *os.File
	identity apkTransitionIdentity
	digest   string
}
type apkRecoveryJournal struct {
	directory *pinnedServiceDirectory
	leaves    map[string]apkRecoveryJournalLeaf
	original  map[string]string
	parent    func() error
	afterHash func(string)
	closed    bool
}

func apkRecoveryNames(directory *pinnedServiceDirectory) ([]string, error) {
	f, err := directory.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := f.Readdirnames(65)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 64 {
		return nil, errors.Join(errors.New("APK recovery journal inventory exceeds its bound"), readErr, closeErr)
	}
	sort.Strings(names)
	return names, nil
}

func apkRecoveryEvidenceNames(historical bool) []string {
	names := strings.Fields("candidate-helper execution-plan.json execution-approval.json pre-dispatch-refused.json native-handoff.json native-gate-intent.json native-gate-publication.json original-runtime.json")
	if historical {
		names = append(names, strings.Fields("source-fence-intent.json source-fenced.json armed.json launcher-prepared.json launcher-target-originals.json launcher-original-cli.bin launcher-original-tui.bin")...)
	}
	return names
}
func apkRecoveryPhaseNames(historical bool) []string {
	if historical {
		return strings.Fields("source-restoration-approval.json source-restored.json source-retire-dispatcher.json source-retire-gate.json source-restoration-closed.json")
	}
	return strings.Fields("pre-exclusion-approval.json pre-exclusion-retire-dispatcher.json pre-exclusion-retire-gate.json pre-exclusion-absent-dispatcher.json pre-exclusion-absent-gate.json pre-exclusion-closed.json")
}

func captureAPKRecoveryJournal(ctx context.Context, directory *pinnedServiceDirectory, historical bool) (returned *apkRecoveryJournal, result error) {
	if ctx == nil || directory == nil {
		return nil, errors.New("APK recovery journal custody is unavailable")
	}
	custody := &apkRecoveryJournal{directory: directory, leaves: map[string]apkRecoveryJournalLeaf{}, original: map[string]string{}}
	defer func() {
		if returned == nil {
			result = errors.Join(result, custody.Close())
		}
	}()
	names, err := apkRecoveryNames(directory)
	if err != nil {
		return nil, err
	}
	originals := apkRecoveryEvidenceNames(historical)
	allowed := append(append(slices.Clone(originals), apkRecoveryPhaseNames(historical)...), "original-runtime", "native-handoff.sock")
	for _, name := range names {
		if !slices.Contains(allowed, name) {
			return nil, errors.New("APK recovery journal contains unknown, pending or attempted evidence")
		}
		if err := custody.capture(ctx, name, ""); err != nil {
			return nil, err
		}
		if slices.Contains(originals, name) {
			custody.original[name] = custody.leaves[name].digest
		}
	}
	required := strings.Fields("candidate-helper execution-plan.json execution-approval.json native-gate-intent.json original-runtime.json")
	if historical {
		required = append(required, "source-fence-intent.json", "native-handoff.json")
	} else {
		required = append(required, "native-gate-publication.json")
	}
	for _, name := range required {
		if !validSHA256(custody.original[name]) {
			return nil, errors.New("APK recovery journal omits required original evidence")
		}
	}
	if err := custody.Revalidate(ctx); err != nil {
		return nil, err
	}
	return custody, nil
}

func (custody *apkRecoveryJournal) capture(ctx context.Context, name, expected string) (result error) {
	if _, present := custody.leaves[name]; present {
		if expected != "" && custody.leaves[name].digest != expected {
			return errors.New("APK recovery record differs from retained authority")
		}
		return custody.check(ctx, name, true)
	}
	flags := os.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if name == "native-handoff.sock" {
		flags = unix.O_PATH | unix.O_NOFOLLOW
	}
	file, err := custody.directory.root.OpenFile(name, flags, 0)
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	identity, err := apkLauncherIdentity(info)
	if err != nil {
		return err
	}
	mode := uint32(syscall.S_IFREG | 0600)
	if name == apkExecutionHelper {
		mode = syscall.S_IFREG | 0700
	}
	if name == "original-runtime" {
		mode = syscall.S_IFDIR | 0750
	}
	if name == "native-handoff.sock" {
		mode = syscall.S_IFSOCK | 0600
	}
	if identity.Mode != mode || int64(identity.UID) != int64(os.Geteuid()) || int64(identity.GID) != int64(os.Getegid()) || identity.Inode == 0 || (mode&syscall.S_IFMT != syscall.S_IFDIR && identity.Links != 1) {
		return errors.New("APK recovery journal entry has unsafe type or metadata")
	}
	leaf := apkRecoveryJournalLeaf{file: file, identity: identity}
	if info.Mode().IsRegular() {
		if identity.Size < 1 || identity.Size > 128<<20 {
			return errors.New("APK recovery journal leaf exceeds its bound")
		}
		hash := sha256.New()
		var total int64
		reader := &nativeHeaderReader{reader: io.NewSectionReader(file, 0, identity.Size), ctx: ctx, limit: identity.Size, total: &total}
		count, err := io.Copy(hash, reader)
		if err != nil || count != identity.Size {
			return errors.Join(errors.New("APK recovery journal read is incomplete"), err)
		}
		leaf.digest = hex.EncodeToString(hash.Sum(nil))
		if expected != "" && leaf.digest != expected {
			return errors.New("APK recovery record differs from its authored bytes")
		}
	}
	custody.leaves[name] = leaf
	if err := custody.check(ctx, name, false); err != nil {
		delete(custody.leaves, name)
		return err
	}
	return nil
}

func (custody *apkRecoveryJournal) check(ctx context.Context, name string, hash bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	leaf := custody.leaves[name]
	same := func() error {
		held, err := leaf.file.Stat()
		if err != nil {
			return err
		}
		named, err := custody.directory.root.Lstat(name)
		if err != nil {
			return err
		}
		for _, info := range []os.FileInfo{held, named} {
			identity, err := apkLauncherIdentity(info)
			if err != nil || identity != leaf.identity {
				return errors.Join(errors.New("APK recovery journal named leaf changed"), err)
			}
		}
		return nil
	}
	if err := same(); err != nil {
		return err
	}
	if hash && leaf.digest != "" {
		h := sha256.New()
		var total int64
		reader := &nativeHeaderReader{reader: io.NewSectionReader(leaf.file, 0, leaf.identity.Size), ctx: ctx, limit: leaf.identity.Size, total: &total}
		n, err := io.Copy(h, reader)
		if err != nil || n != leaf.identity.Size || hex.EncodeToString(h.Sum(nil)) != leaf.digest {
			return errors.Join(errors.New("APK recovery journal retained bytes changed"), err)
		}
		if custody.afterHash != nil {
			custody.afterHash(name)
		}
	}
	return same()
}
func (custody *apkRecoveryJournal) membership() error {
	names, err := apkRecoveryNames(custody.directory)
	if err != nil {
		return err
	}
	expected := make([]string, 0, len(custody.leaves))
	for name := range custody.leaves {
		expected = append(expected, name)
	}
	sort.Strings(expected)
	if !slices.Equal(names, expected) {
		return errors.New("APK recovery journal complete membership changed")
	}
	return nil
}
func (custody *apkRecoveryJournal) Revalidate(ctx context.Context) error {
	if ctx == nil || custody == nil || custody.closed {
		return errors.New("APK recovery journal custody is closed")
	}
	parent := func() error {
		err := attestRetainedDirectoryParent(custody.directory.file.Name(), custody.directory, false)
		if custody.parent != nil {
			err = errors.Join(err, custody.parent())
		}
		return err
	}
	if err := errors.Join(parent(), custody.membership()); err != nil {
		return err
	}
	names := make([]string, 0, len(custody.leaves))
	for name := range custody.leaves {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := custody.check(ctx, name, true); err != nil {
			return err
		}
	}
	if err := custody.membership(); err != nil {
		return err
	}
	for _, name := range names {
		if err := custody.check(ctx, name, false); err != nil {
			return err
		}
	}
	return errors.Join(ctx.Err(), parent())
}
func (custody *apkRecoveryJournal) Admit(ctx context.Context, name string, raw []byte) error {
	if len(raw) == 0 {
		return errors.New("APK recovery cannot admit an empty phase record")
	}
	if err := custody.capture(ctx, name, apkTransitionDigest(raw)); err != nil {
		return err
	}
	return custody.Revalidate(ctx)
}
func (custody *apkRecoveryJournal) Close() error {
	if custody == nil || custody.closed {
		return nil
	}
	custody.closed = true
	var result error
	for _, leaf := range custody.leaves {
		result = errors.Join(result, leaf.file.Close())
	}
	return result
}

// RevalidateNames is the final bounded sweep after other custody owners finish
// hashing their retained subtrees. No later long read can hide an earlier leaf
// replacement or a detached preparation lock.
func (custody *apkRecoveryJournal) RevalidateNames(ctx context.Context) error {
	if ctx == nil || custody == nil || custody.closed {
		return errors.New("APK recovery final named custody is unavailable")
	}
	if err := custody.membership(); err != nil {
		return err
	}
	for name := range custody.leaves {
		if err := custody.check(ctx, name, false); err != nil {
			return err
		}
	}
	if err := attestRetainedDirectoryParent(custody.directory.file.Name(), custody.directory, false); err != nil {
		return err
	}
	if custody.parent != nil {
		return errors.Join(ctx.Err(), custody.parent())
	}
	return ctx.Err()
}

// Identity evidence crosses the separate review/apply boundary. Equal bytes in
// a replacement inode cannot reuse an approval captured before that replacement.
func (custody *apkRecoveryJournal) EvidenceIdentities() map[string]apkTransitionIdentity {
	result := map[string]apkTransitionIdentity{}
	for name := range custody.original {
		result[name] = custody.leaves[name].identity
	}
	for _, name := range []string{"original-runtime", "native-handoff.sock"} {
		if leaf, exists := custody.leaves[name]; exists {
			result[name] = leaf.identity
		}
	}
	return result
}
