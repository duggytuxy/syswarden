//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type debFinishPrivateLeaf struct {
	name  string
	mode  os.FileMode
	proof debFinishFile
}

func debFinishPrivateLeaves(i debFinishIntent, s debFinishSeal) [3]debFinishPrivateLeaf {
	ticket, _ := debFinishTicket(i)
	return [3]debFinishPrivateLeaf{{ticket, 0600, s.Ticket}, {"terminal-prerm", 0400, s.RetainedPrerm}, {debFinishHelper, 0500, i.Helper}}
}

func debFinishPrivateObject(dir *pinnedServiceDirectory, name string, leaf debFinishPrivateLeaf) (bool, error) {
	f, err := dir.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	object, err := inspectDEBFinishFile(f, leaf.mode, leaf.proof.Bytes)
	if err != nil || object != leaf.proof {
		return false, errors.Join(errors.New("private Debian retirement object differs from its enrolled generation"), err)
	}
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	named, err := dir.root.Lstat(name)
	if err != nil || !os.SameFile(info, named) {
		return false, errors.Join(errors.New("original Debian private retirement name changed"), err)
	}
	return true, nil
}

func debFinishPrivateInventory(dir *pinnedServiceDirectory, i debFinishIntent, s debFinishSeal) ([3]uint8, error) {
	var state [3]uint8
	allowed := map[string]bool{"intent.json": true, "sealed.json": true, "applying.json": true, "closed.json": true, "retired-barrier": true}
	for n, leaf := range debFinishPrivateLeaves(i, s) {
		staged := "retiring-" + leaf.name
		allowed[leaf.name], allowed[staged] = true, true
		live, err := debFinishPrivateObject(dir, leaf.name, leaf)
		if err != nil {
			return state, err
		}
		moved, err := debFinishPrivateObject(dir, staged, leaf)
		if err != nil {
			return state, err
		}
		if live && moved {
			return state, errors.New("private Debian retirement has duplicate original entries")
		}
		if live {
			state[n] = 1
		}
		if moved {
			state[n] = 2
		}
	}
	return state, debFinishValidateEntries(dir, allowed)
}

// Rename complete custody in one native directory operation before retiring
// its private executables. The global hook can no longer select any of them.
func debFinishArchiveAndRetire(dir *pinnedServiceDirectory, i debFinishIntent, s debFinishSeal, raw, sealed []byte, c debFinishClosed) error {
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(debFinishRoot))
	if err != nil {
		return err
	}
	defer parent.close()
	if err := attestRetainedDirectoryParent(debFinishRoot, dir, false); err != nil {
		return err
	}
	if c.Decision.IntentSHA256 != apkTransitionDigest(raw) || c.Decision.SealSHA256 != apkTransitionDigest(sealed) {
		return errors.New("Debian archive decision changed")
	}
	live, err := debFinishPrivateInventory(dir, i, s)
	if err != nil || live != [3]uint8{1, 1, 1} {
		return errors.Join(errors.New("Debian private retirement lost original custody before archive"), err)
	}
	archive := debFinishArchiveName(i.Nonce)
	if err := unix.Renameat2(parent.fd, filepath.Base(debFinishRoot), parent.fd, archive, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := parent.sync(); err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(debFinishRoot), archive)
	if err := attestRetainedDirectoryParent(path, dir, false); err != nil {
		return err
	}
	return debFinishRetirePrivate(dir, i, s, c)
}

func debFinishRetirePrivate(dir *pinnedServiceDirectory, i debFinishIntent, s debFinishSeal, c debFinishClosed) error {
	state, err := debFinishPrivateInventory(dir, i, s)
	if err != nil {
		return err
	}
	for index, leaf := range debFinishPrivateLeaves(i, s) {
		if state[index] == 0 {
			continue
		}
		staging := "retiring-" + leaf.name
		if state[index] == 1 {
			if err := unix.Renameat2(dir.fd, leaf.name, dir.fd, staging, unix.RENAME_NOREPLACE); err != nil {
				return err
			}
			if err := dir.sync(); err != nil {
				return err
			}
		}
		original, err := debFinishPrivateObject(dir, staging, leaf)
		if err != nil || !original {
			return errors.Join(errors.New("Debian private retirement staged another generation"), err)
		}
		if err := unix.Unlinkat(dir.fd, staging, 0); err != nil {
			return err
		}
		if err := dir.sync(); err != nil {
			return err
		}
	}
	state, err = debFinishPrivateInventory(dir, i, s)
	if err != nil || state != [3]uint8{} {
		return errors.Join(errors.New("Debian private executable retirement is incomplete"), err)
	}
	digest, err := debFinishDigest(c)
	if err != nil {
		return err
	}
	return writeAPKHookDirectoryRecord(dir, "finished.json", []byte(digest+"\n"))
}

func debFinishOutstandingArchive() (string, error) {
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(debFinishRoot))
	if err != nil {
		return "", err
	}
	defer parent.close()
	entries, err := parent.file.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 4096 {
		return "", errors.Join(errors.New("Debian private backup inventory exceeds its bound"), err)
	}
	var pending string
	for _, leaf := range entries {
		nonce, ok := strings.CutPrefix(leaf, debFinishArchiveName(""))
		if !ok || !validSHA256(nonce) {
			continue
		}
		path := filepath.Join(filepath.Dir(debFinishRoot), leaf)
		dir, err := debFinishRootAt(path, false)
		if err != nil {
			return "", err
		}
		finished, readErr := readAPKTransitionBytes(dir, "finished.json", 65)
		dir.close()
		if readErr == nil {
			if len(finished) != 65 || finished[64] != '\n' || !validSHA256(string(finished[:64])) {
				return "", errors.New("Debian private completion receipt is malformed")
			}
			continue
		}
		if !errors.Is(readErr, os.ErrNotExist) {
			return "", readErr
		}
		if pending != "" {
			return "", errors.New("multiple incomplete private Debian retirements require independent review")
		}
		pending = path
	}
	if pending == "" {
		return "", errors.New("no pending Debian removal transaction")
	}
	return pending, nil
}

// After the active directory was durably archived, recovery is limited to
// deletion of the three positively identified private staging originals.
func (a debFinishActor) archived(ctx context.Context) (string, error) {
	path, err := debFinishOutstandingArchive()
	if err != nil {
		return "", err
	}
	dir, err := debFinishRootAt(path, false)
	if err != nil {
		return "", err
	}
	defer dir.close()
	i, raw, err := readDEBFinishIntentAt(dir, false)
	if err != nil {
		return "", err
	}
	if filepath.Base(path) != debFinishArchiveName(i.Nonce) {
		return "", errors.New("Debian archive does not match the original enrollment")
	}
	if err := observeDebFinishSource(ctx, i, true); err != nil {
		return "", err
	}
	s, sealed, err := debFinishReadSeal(dir, i, raw)
	if err != nil {
		return "", err
	}
	b, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return "", err
	}
	defer b.close()
	var digest string
	err = b.withLease(ctx, i.Backend, func() error {
		if err := attestRetainedDirectoryParent(path, dir, false); err != nil {
			return err
		}
		match, err := debFinishManager(ctx, i, true)
		if err != nil || !match {
			return errors.Join(errors.New("Debian native transaction is unavailable for recovery"), err)
		}
		current, err := s.Checkpoint.terminal(b)
		if err != nil {
			return err
		}
		spent, where, err := s.locateDebianBarrier(dir, true)
		if err != nil {
			return err
		}
		defer spent.Close()
		if where != "retired" {
			return errors.New("Debian archived removal does not hold its original spent barrier")
		}
		c, ok, err := readDebFinishClosed(dir)
		if err != nil || !ok {
			return errors.Join(errors.New("missing original Debian completion evidence"), err)
		}
		decision, started, err := debFinishPrevious(dir)
		if err != nil || !started || c.Decision != decision || !c.TerminalVerified || c.OriginalBarrier != s.Barrier {
			return errors.Join(errors.New("incomplete Debian private retirement evidence"), err)
		}
		boot, err := debFinishBootID()
		if err != nil {
			return err
		}
		review := debFinishReview{IntentSHA256: apkTransitionDigest(raw), SealSHA256: apkTransitionDigest(sealed), Current: current, Barrier: where, Boot: boot, Applying: true}
		if !debFinishDecisionMatches(decision, review) {
			return errors.New("Debian archive decision differs from present evidence")
		}
		state, err := debFinishPrivateInventory(dir, i, s)
		if err != nil {
			return err
		}
		digest, err = debFinishDigest(struct {
			Review  debFinishReview
			Private [3]uint8
		}{review, state})
		if err != nil {
			return err
		}
		if err := debFinishValidateApproval(a.review, a.approval, digest); err != nil {
			return err
		}
		if a.review {
			a.describe(i, review, digest, "Finish retirement of the enrolled private files")
			return nil
		}
		return debFinishRetirePrivate(dir, i, s, c)
	})
	return digest, err
}
