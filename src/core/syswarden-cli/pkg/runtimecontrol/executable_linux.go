//go:build linux

package runtimecontrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type executableDirectory struct {
	path     string
	root     *os.Root
	identity os.FileInfo
}

// Executable retains the reviewed installed image, independently of a daemon's
// reply. All ancestor directories and the exact linked image remain bound.
type Executable struct {
	directories []executableDirectory
	file        *os.File
	identity    os.FileInfo
	name        string
	digest      string
}

func CaptureInstalledCore(ctx context.Context) (*Executable, error) {
	return captureExecutableAt(ctx, "/", "opt/syswarden/bin/syswarden-core", 0)
}

func captureExecutableAt(ctx context.Context, base, relative string, uid int) (_ *Executable, result error) {
	if ctx == nil || uid < 0 || !filepath.IsAbs(base) || filepath.Clean(base) != base || !filepath.IsLocal(relative) || filepath.Clean(relative) != relative || relative == "." {
		return nil, errors.New("executable capture requires a canonical absolute path and live context")
	}
	image := &Executable{name: filepath.Base(relative)}
	defer func() {
		if result != nil {
			result = errors.Join(result, image.Close())
		}
	}()
	parents := []string{base}
	parent := base
	for _, component := range strings.Split(filepath.Dir(relative), "/") {
		if component == "" || component == "." {
			continue
		}
		parent = filepath.Join(parent, component)
		parents = append(parents, parent)
	}
	for _, parent := range parents {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		before, err := os.Lstat(parent)
		if err != nil {
			return nil, err
		}
		if !secureOwner(before, uid) || !before.IsDir() || before.Mode().Perm()&0022 != 0 {
			return nil, errors.New("core executable ancestor is not a protected real directory")
		}
		root, err := os.OpenRoot(parent)
		if err != nil {
			return nil, err
		}
		image.directories = append(image.directories, executableDirectory{parent, root, before})
		opened, err := root.Stat(".")
		if err != nil || !sameDirectory(before, opened) {
			return nil, errors.New("executable ancestor changed while opening")
		}
	}
	root := image.directories[len(image.directories)-1].root
	before, err := root.Lstat(image.name)
	if err != nil {
		return nil, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !secureOwner(before, uid) || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || before.Mode().Perm()&0111 == 0 || st.Nlink != 1 || before.Size() <= 0 || before.Size() > maximumExecutableBytes {
		return nil, errors.New("installed core executable metadata is unsafe")
	}
	image.file, err = root.OpenFile(image.name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	image.identity = before
	image.digest, err = image.hash()
	if err != nil {
		return nil, err
	}
	if err := image.Revalidate(ctx); err != nil {
		return nil, err
	}
	return image, nil
}

func sameDirectory(a, b os.FileInfo) bool {
	if a == nil || b == nil || !a.IsDir() || !b.IsDir() || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, yes := b.Sys().(*syscall.Stat_t)
	return ok && yes && x.Uid == y.Uid && x.Gid == y.Gid
}

func (image *Executable) hash() (string, error) {
	if image == nil || image.file == nil || image.identity == nil {
		return "", errors.New("executable custody is closed")
	}
	before, err := image.file.Stat()
	if err != nil || !sameExecutable(image.identity, before) {
		return "", errors.New("retained executable changed")
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.NewSectionReader(image.file, 0, maximumExecutableBytes+1))
	if err != nil || count != before.Size() {
		return "", errors.New("retained executable could not be completely read")
	}
	after, err := image.file.Stat()
	if err != nil || !sameExecutable(before, after) {
		return "", errors.New("retained executable changed during hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (image *Executable) SHA256() string {
	if image == nil {
		return ""
	}
	return image.digest
}

func (image *Executable) Revalidate(ctx context.Context) error {
	if ctx == nil {
		return errors.New("executable revalidation requires context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if image == nil || image.file == nil || len(image.directories) == 0 || !validDigest(image.digest) {
		return errors.New("executable custody is unavailable")
	}
	for _, parent := range image.directories {
		linked, err := os.Lstat(parent.path)
		if err != nil || !sameDirectory(parent.identity, linked) {
			return errors.New("executable ancestor was replaced")
		}
		opened, err := parent.root.Stat(".")
		if err != nil || !sameDirectory(parent.identity, opened) {
			return errors.New("executable ancestor custody changed")
		}
	}
	parent := image.directories[len(image.directories)-1].root
	linked, err := parent.Lstat(image.name)
	if err != nil || !sameExecutable(image.identity, linked) {
		return errors.New("installed executable was replaced")
	}
	digest, err := image.hash()
	if err != nil || digest != image.digest {
		return errors.New("installed executable bytes changed")
	}
	return ctx.Err()
}

func (image *Executable) Close() error {
	if image == nil {
		return nil
	}
	var result error
	if image.file != nil {
		result = errors.Join(result, image.file.Close())
		image.file = nil
	}
	for i := len(image.directories) - 1; i >= 0; i-- {
		result = errors.Join(result, image.directories[i].root.Close())
	}
	image.directories = nil
	return result
}
