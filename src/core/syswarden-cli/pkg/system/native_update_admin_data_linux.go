//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
)

// A user crontab is preservation data, never execution authority. Its real
// owner, group, permissions, attributes and bytes remain part of the original
// witness. The separately pinned production spool root retains strict root
// custody; no symlink is followed and no configuration is interpreted.
func captureNativeUpdateCronSpool(ctx context.Context, reader *nativeOpenRCRead) error {
	const name = "var/spool/cron"
	before, parent, err := reader.entry(name)
	if errors.Is(err, os.ErrNotExist) {
		return reader.absent(name)
	}
	if err != nil {
		return err
	}
	if !reader.trusted(before, true, false) {
		return errors.Join(errors.New("native cron spool root is unsafe"), parent.Close())
	}
	raw, err := captureNativeUpdateDataDirectory(ctx, parent, path.Base(name))
	closeErr := parent.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	reader.proofs["cron-spool-preserved-data"] = nativeOpenRCProof{content: apkTransitionDigest(raw)}
	return ctx.Err()
}

type nativeUpdateDataEntry struct {
	Path             string                `json:"path"`
	Identity         apkTransitionIdentity `json:"identity"`
	ContentSHA256    string                `json:"content_sha256"`
	AttributesSHA256 string                `json:"attributes_sha256"`
}

func captureNativeUpdateDataDirectory(ctx context.Context, parent *os.Root, name string) (result []byte, err error) {
	records, err := captureNativeUpdateDataEntries(ctx, parent, name)
	if err != nil {
		return nil, err
	}
	return json.Marshal(records)
}

func captureNativeUpdateDataEntries(ctx context.Context, parent *os.Root, name string) ([]nativeUpdateDataEntry, error) {
	if ctx == nil || parent == nil || path.Base(name) != name || name == "." || name == ".." {
		return nil, errors.New("native preserved data root is invalid")
	}
	records := []nativeUpdateDataEntry{}
	remaining := nativeOpenRCInventoryLimit
	var inspect func(*os.Root, string, string, int) error
	inspect = func(directory *os.Root, base, relative string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining--
		if remaining < 0 || depth > 8 {
			return errors.New("native preserved data inventory exceeds bound")
		}
		before, err := directory.Lstat(base)
		if err != nil {
			return err
		}
		st, ok := before.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("native preserved data metadata unavailable")
		}
		record := nativeUpdateDataEntry{Path: relative, Identity: apkTransitionStat(st)}
		record.AttributesSHA256, err = nativeUpdateDataAttributes(directory, base)
		if err != nil {
			return err
		}
		switch {
		case before.Mode().IsRegular():
			if before.Size() < 0 || before.Size() > 1<<20 {
				return errors.New("native preserved data file exceeds bound")
			}
			file, e := directory.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			opened, e := file.Stat()
			if e == nil && (!os.SameFile(before, opened) || apkTransitionStat(opened.Sys().(*syscall.Stat_t)) != record.Identity) {
				e = errors.New("native preserved data file changed while opening")
			}
			digest := sha256.New()
			if e == nil {
				var count int64
				count, e = io.Copy(digest, io.LimitReader(file, before.Size()+1))
				if e == nil && count != before.Size() {
					e = errors.New("native preserved data file changed during read")
				}
			}
			e = errors.Join(e, file.Close())
			if e != nil {
				return e
			}
			record.ContentSHA256 = hex.EncodeToString(digest.Sum(nil))
		case before.Mode()&os.ModeSymlink != 0:
			target, e := directory.Readlink(base)
			if e != nil || len(target) > 4096 {
				return errors.Join(errors.New("native preserved data link exceeds bound"), e)
			}
			record.ContentSHA256 = apkTransitionDigest([]byte(target))
		case before.IsDir():
			child, e := directory.OpenRoot(base)
			if e != nil {
				return e
			}
			e = func() (result error) {
				defer func() { result = errors.Join(result, child.Close()) }()
				opened, e := child.Stat(".")
				if e != nil {
					return e
				}
				if !os.SameFile(before, opened) || apkTransitionStat(opened.Sys().(*syscall.Stat_t)) != record.Identity {
					return errors.New("native preserved data directory changed while opening")
				}
				file, e := child.Open(".")
				if e != nil {
					return e
				}
				entries, readErr := file.ReadDir(remaining + 1)
				closeErr := file.Close()
				if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > remaining {
					return errors.Join(errors.New("native preserved data directory exceeds bound"), readErr, closeErr)
				}
				names := make([]string, 0, len(entries))
				for _, entry := range entries {
					names = append(names, entry.Name())
				}
				sort.Strings(names)
				record.ContentSHA256 = apkTransitionDigest([]byte(strings.Join(names, "\n")))
				for _, entry := range names {
					if e := inspect(child, entry, path.Join(relative, entry), depth+1); e != nil {
						return e
					}
				}
				return nil
			}()
			if e != nil {
				return e
			}
		default:
			return errors.New("native preserved data contains an unsupported object")
		}
		after, e := directory.Lstat(base)
		if e != nil {
			return e
		}
		attributes, e := nativeUpdateDataAttributes(directory, base)
		if e != nil {
			return e
		}
		if !os.SameFile(before, after) || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != record.Identity || attributes != record.AttributesSHA256 {
			return errors.New("native preserved data changed during capture")
		}
		records = append(records, record)
		return ctx.Err()
	}
	if err := inspect(parent, name, name, 0); err != nil {
		return nil, err
	}
	return records, nil
}
func nativeUpdateDataAttributes(parent *os.Root, name string) (result string, err error) {
	directory, err := parent.Open(".")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, directory.Close()) }()
	protected := fmt.Sprintf("/proc/self/fd/%d/%s", directory.Fd(), name)
	count, err := unix.Llistxattr(protected, nil)
	if errors.Is(err, unix.ENOTSUP) {
		return apkTransitionDigest(nil), nil
	}
	if err != nil {
		return "", err
	}
	if count < 0 || count > 8192 {
		return "", errors.New("native preserved attributes exceed bound")
	}
	if count == 0 {
		return apkTransitionDigest(nil), nil
	}
	names := make([]byte, count)
	n, err := unix.Llistxattr(protected, names)
	if err != nil || n != count || names[len(names)-1] != 0 {
		return "", errors.Join(errors.New("native preserved attributes changed"), err)
	}
	keys := strings.Split(string(names[:len(names)-1]), "\x00")
	sort.Strings(keys)
	type attribute struct {
		Name  string
		Value []byte
	}
	values := []attribute{}
	total := 0
	for _, key := range keys {
		if key == "" {
			return "", errors.New("native preserved attribute name is empty")
		}
		size, e := unix.Lgetxattr(protected, key, nil)
		if e != nil {
			return "", e
		}
		if size < 0 || size > 64<<10 || total > 64<<10-size {
			return "", errors.New("native preserved attributes exceed bound")
		}
		total += size
		value := make([]byte, size)
		n, e := unix.Lgetxattr(protected, key, value)
		if e != nil || n != size {
			return "", errors.Join(errors.New("native preserved attribute changed"), e)
		}
		values = append(values, attribute{key, value})
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}
