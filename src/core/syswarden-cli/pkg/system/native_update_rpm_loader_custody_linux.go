//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type nativeRPMLoaderAlias struct {
	file     *os.File
	identity nativeRPMQueryIdentity
	target   string
}

type nativeRPMLoaderEdge struct {
	from, needed, lookup, canonical string
}

// This resource is never serialized as authority. Only the outer constructor
// attaches an already authenticated, live consumer. Descriptor ownership stays
// explicit: entry/aliases/parents/watch are owned; runtime files are borrowed.
type nativeRPMCLILoaderCustody struct {
	consumer   *nativeRPMConsumerCustody
	root       string
	uid, gid   uint32
	entry      *os.File
	entryImage nativeRPMQueryImage
	borrowed   map[string]*os.File
	images     map[string]nativeRPMQueryImage
	parents    map[string]*pinnedServiceDirectory
	parentIDs  map[string]nativeRPMQueryIdentity
	membership map[string][]string
	aliases    map[string]nativeRPMLoaderAlias
	objects    map[string]*nativeRPMELFInputs
	edges      []nativeRPMLoaderEdge
	watch      int
	closed     bool
}

func (c *nativeRPMCLILoaderCustody) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	var err error
	if c.entry != nil {
		err = errors.Join(err, c.entry.Close())
	}
	for _, alias := range c.aliases {
		err = errors.Join(err, alias.file.Close())
	}
	for _, parent := range c.parents {
		err = errors.Join(err, closeAPKExecutionDirectory(parent))
	}
	if c.watch >= 0 {
		err = errors.Join(err, unix.Close(c.watch))
		c.watch = -1
	}
	return err
}

func (c *nativeRPMCLILoaderCustody) path(name string) string {
	return nativeRPMQueryLogical(c.root, name)
}

func nativeRPMLoaderDirectoryNames(parent *pinnedServiceDirectory) ([]string, error) {
	reader, err := parent.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := reader.Readdirnames(4097)
	closeErr := reader.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 4096 {
		return nil, errors.Join(errors.New("RPM loader directory exceeds its membership bound"), readErr, closeErr)
	}
	sort.Strings(names)
	return names, nil
}

func (c *nativeRPMCLILoaderCustody) holdParents() error {
	for _, name := range []string{"/", "/etc", "/usr", "/usr/bin", "/usr/lib64"} {
		parent, err := openExistingPinnedServiceDirectory(c.path(name))
		if err != nil {
			return err
		}
		c.parents[name] = parent
		mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ONLYDIR)
		if _, err := unix.InotifyAddWatch(c.watch, fmt.Sprintf("/proc/self/fd/%d", parent.fd), mask); err != nil {
			return err
		}
		info, err := parent.file.Stat()
		if err != nil {
			return err
		}
		c.parentIDs[name], err = nativeRPMQueryInfo(info, c.uid, c.gid, true)
		if err != nil {
			return err
		}
		c.membership[name], err = nativeRPMLoaderDirectoryNames(parent)
		if err != nil {
			return err
		}
	}
	return nil
}

func nativeRPMLoaderAliasInfo(info os.FileInfo, uid, gid uint32) (nativeRPMQueryIdentity, error) {
	var empty nativeRPMQueryIdentity
	if info == nil || info.Mode()&os.ModeSymlink == 0 {
		return empty, errors.New("RPM loader alias is not a symbolic link")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || info.Size() < 1 || info.Size() > 255 {
		return empty, errors.New("RPM loader alias lacks protected exact identity")
	}
	return nativeRPMQueryIdentity{uint64(st.Dev), st.Ino, st.Nlink, info.Size(), uint32(info.Mode().Perm()), st.Uid, st.Gid, st.Mtim.Sec*1e9 + st.Mtim.Nsec, st.Ctim.Sec*1e9 + st.Ctim.Nsec}, nil
}

func nativeRPMLoaderReadlink(fd int, name string) (string, error) {
	var wire [256]byte
	n, err := unix.Readlinkat(fd, name, wire[:])
	if err != nil {
		return "", err
	}
	if n == 0 || n == len(wire) || strings.IndexByte(string(wire[:n]), 0) >= 0 {
		return "", errors.New("RPM loader alias exceeds its exact byte bound")
	}
	return string(wire[:n]), nil
}

func (c *nativeRPMCLILoaderCustody) holdAlias(name string) (string, error) {
	if alias, ok := c.aliases[name]; ok {
		return alias.target, nil
	}
	parent := c.parents[filepath.Dir(name)]
	if parent == nil || len(c.aliases) >= 129 {
		return "", errors.New("RPM loader alias lacks a bounded held parent")
	}
	fd, err := unix.Openat(parent.fd, filepath.Base(name), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	file := os.NewFile(uintptr(fd), c.path(name))
	if file == nil {
		_ = unix.Close(fd)
		return "", errors.New("RPM loader alias descriptor is unavailable")
	}
	c.aliases[name] = nativeRPMLoaderAlias{file: file}
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	id, err := nativeRPMLoaderAliasInfo(info, c.uid, c.gid)
	if err != nil {
		return "", err
	}
	target, err := nativeRPMLoaderReadlink(fd, "")
	if err != nil || int64(len(target)) != id.Size {
		return "", errors.Join(errors.New("RPM loader alias bytes changed"), err)
	}
	c.aliases[name] = nativeRPMLoaderAlias{file, id, target}
	return target, nil
}

func (c *nativeRPMCLILoaderCustody) absentInputs() error {
	for _, name := range []string{"/etc/ld.so.preload", "/usr/lib64/glibc-hwcaps"} {
		parent := c.parents[filepath.Dir(name)]
		if _, err := parent.root.Lstat(filepath.Base(name)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("RPM loader customization or hwcaps membership is not admitted"), err)
		}
	}
	return nil
}

func (c *nativeRPMCLILoaderCustody) checkAlias(name string, alias nativeRPMLoaderAlias) error {
	info, err := alias.file.Stat()
	if err != nil {
		return err
	}
	id, err := nativeRPMLoaderAliasInfo(info, c.uid, c.gid)
	parent := c.parents[filepath.Dir(name)]
	named, namedErr := parent.root.Lstat(filepath.Base(name))
	if err != nil || namedErr != nil || id != alias.identity || !os.SameFile(info, named) {
		return errors.Join(errors.New("RPM retained loader alias changed identity"), err, namedErr)
	}
	target, err := nativeRPMLoaderReadlink(int(alias.file.Fd()), "")
	current, namedErr := nativeRPMLoaderReadlink(parent.fd, filepath.Base(name))
	if err != nil || namedErr != nil || target != alias.target || current != target {
		return errors.Join(errors.New("RPM retained loader alias changed bytes"), err, namedErr)
	}
	return nil
}

func (c *nativeRPMCLILoaderCustody) checkFile(name string, file *os.File, image nativeRPMQueryImage) error {
	if file == nil || image.Path != name {
		return errors.New("RPM loader object lacks its actual retained descriptor")
	}
	parent := c.parents[filepath.Dir(name)]
	if parent == nil {
		return errors.New("RPM loader object lacks parent custody")
	}
	before, err := file.Stat()
	if err != nil {
		return err
	}
	id, err := nativeRPMQueryInfo(before, c.uid, c.gid, false)
	if err != nil {
		return err
	}
	digest, err := nativeRPMQueryHash(file)
	if err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil {
		return err
	}
	final, err := nativeRPMQueryInfo(after, c.uid, c.gid, false)
	named, namedErr := parent.root.Lstat(filepath.Base(name))
	if err != nil || namedErr != nil || !os.SameFile(after, named) || id != final || id != image.Identity || digest != image.SHA256 {
		return errors.Join(errors.New("RPM loader object bytes, name or identity changed"), err, namedErr)
	}
	return nil
}

func (c *nativeRPMCLILoaderCustody) resolve(lookup string, runtime map[string]*os.File, images map[string]nativeRPMQueryImage) (string, error) {
	name := strings.TrimPrefix(lookup, "/lib64/")
	if _, ok := nativeRPMLoaderCacheKey(name); !ok || lookup != "/lib64/"+name {
		return "", errors.New("RPM loader lookup is outside the finite library root")
	}
	parent := c.parents["/usr/lib64"]
	info, err := parent.root.Lstat(name)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := c.holdAlias("/usr/lib64/" + name)
		if err != nil {
			return "", err
		}
		if _, ok := nativeRPMLoaderCacheKey(target); !ok || target == name || filepath.Base(target) != target {
			return "", errors.New("RPM loader SONAME alias target is not an admitted basename")
		}
		name = target
		info, err = parent.root.Lstat(name)
		if err != nil {
			return "", err
		}
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("RPM loader target is chained or special")
	}
	canonical := "/usr/lib64/" + name
	image, ok := images[canonical]
	if !ok || runtime[canonical] == nil {
		return "", errors.New("RPM loader dependency is absent from fresh consumer custody")
	}
	if err := c.checkFile(canonical, runtime[canonical], image); err != nil {
		return "", err
	}
	c.borrowed[canonical], c.images[canonical] = runtime[canonical], image
	return canonical, nil
}

// This common constructor performs the real file/alias/watch operations. Its
// result has no consumer authority until the outer native constructor attaches
// a freshly validated owner. Component fixtures use this same body under their
// private root and cannot obtain an admitted native resource from it.
func inspectRetainedNativeRPMLoader(ctx context.Context, root string, uid, gid uint32, runtime map[string]*os.File, images map[string]nativeRPMQueryImage) (_ *nativeRPMCLILoaderCustody, result error) {
	if ctx == nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("RPM loader inspection lacks its exact root and context")
	}
	c := &nativeRPMCLILoaderCustody{root: root, uid: uid, gid: gid, borrowed: map[string]*os.File{}, images: map[string]nativeRPMQueryImage{}, parents: map[string]*pinnedServiceDirectory{}, parentIDs: map[string]nativeRPMQueryIdentity{}, membership: map[string][]string{}, aliases: map[string]nativeRPMLoaderAlias{}, objects: map[string]*nativeRPMELFInputs{}, watch: -1}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	var err error
	c.watch, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	if err := c.holdParents(); err != nil {
		return nil, err
	}
	if target, err := c.holdAlias("/lib64"); err != nil || target != "usr/lib64" {
		return nil, errors.Join(errors.New("RPM loader root alias differs from its finite profile"), err)
	}
	if err := c.absentInputs(); err != nil {
		return nil, err
	}
	c.entry, err = c.parents["/usr/bin"].root.OpenFile("rpm", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	info, err := c.entry.Stat()
	if err != nil {
		return nil, err
	}
	id, err := nativeRPMQueryInfo(info, uid, gid, false)
	if err != nil || id.Mode&0111 == 0 {
		return nil, errors.Join(errors.New("RPM loader entry is not a protected executable"), err)
	}
	digest, err := nativeRPMQueryHash(c.entry)
	if err != nil {
		return nil, err
	}
	c.entryImage = nativeRPMQueryImage{"/usr/bin/rpm", id, digest}
	cache := runtime["/etc/ld.so.cache"]
	cacheImage, ok := images["/etc/ld.so.cache"]
	if !ok || cache == nil {
		return nil, errors.New("RPM loader cache is absent from fresh retained inputs")
	}
	if err := c.checkFile("/etc/ld.so.cache", cache, cacheImage); err != nil {
		return nil, err
	}
	c.borrowed[cacheImage.Path], c.images[cacheImage.Path] = cache, cacheImage
	entry, err := readNativeRPMELFInputs(c.entry, id.Size)
	if err != nil || entry.Interpreter != "/lib64/ld-linux-x86-64.so.2" || entry.SONAME != "" {
		return nil, errors.Join(errors.New("RPM loader entry interpreter is not admitted"), err)
	}
	c.objects["/usr/bin/rpm"] = entry
	interpreter, err := c.resolve(entry.Interpreter, runtime, images)
	if err != nil {
		return nil, err
	}
	c.edges = append(c.edges, nativeRPMLoaderEdge{"/usr/bin/rpm", "PT_INTERP", entry.Interpreter, interpreter})
	queue := []string{"/usr/bin/rpm", interpreter}
	visited := map[string]bool{}
	var total int64
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := queue[0]
		queue = queue[1:]
		if visited[name] {
			continue
		}
		if len(visited) >= 128 {
			return nil, errors.New("RPM loader graph exceeds its object bound")
		}
		visited[name] = true
		object := c.objects[name]
		if name == "/usr/bin/rpm" {
			total += c.entryImage.Identity.Size
		} else {
			total += c.images[name].Identity.Size
			object, err = readNativeRPMELFInputs(c.borrowed[name], c.images[name].Identity.Size)
			if err != nil {
				return nil, err
			}
			c.objects[name] = object
		}
		if total > nativeRPMQueryLimit {
			return nil, errors.New("RPM loader graph exceeds its aggregate byte bound")
		}
		if len(object.Needed) == 0 {
			continue
		}
		decisions, err := readNativeRPMLoaderCacheInputs(cache, cacheImage.Identity.Size, object.Needed)
		if err != nil {
			return nil, err
		}
		for _, decision := range decisions {
			if len(c.edges) >= 1024 {
				return nil, errors.New("RPM loader graph exceeds its dependency bound")
			}
			canonical, err := c.resolve(decision.Path, runtime, images)
			if err != nil {
				return nil, err
			}
			c.edges = append(c.edges, nativeRPMLoaderEdge{name, decision.Needed, decision.Path, canonical})
			queue = append(queue, canonical)
		}
	}
	// Native lookup can reuse an already loaded SONAME before consulting the
	// cache. Refuse alias/collision semantics outside this exact-name profile.
	sonames := map[string]string{}
	for name, object := range c.objects {
		if name == "/usr/bin/rpm" {
			continue
		}
		if object.SONAME == "" || sonames[object.SONAME] != "" {
			return nil, errors.New("RPM loader graph has missing or ambiguous SONAME authority")
		}
		sonames[object.SONAME] = name
	}
	for _, edge := range c.edges {
		wanted := edge.needed
		if wanted == "PT_INTERP" {
			wanted = "ld-linux-x86-64.so.2"
		}
		if c.objects[edge.canonical].SONAME != wanted {
			return nil, errors.New("RPM loader dependency differs from its retained SONAME")
		}
	}
	if err := c.revalidateInputs(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *nativeRPMCLILoaderCustody) revalidateInputs(ctx context.Context) error {
	if c == nil || c.closed || ctx == nil || c.watch < 0 {
		return errors.New("RPM loader custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Reuse the existing exact event/refusal semantics without transferring
	// ownership of this watch to a temporary source object.
	watch := nativeRPMQuerySource{watch: c.watch}
	if err := watch.events(); err != nil {
		return err
	}
	for name, parent := range c.parents {
		if err := attestRetainedDirectoryParent(c.path(name), parent, false); err != nil {
			return err
		}
		info, err := parent.file.Stat()
		if err != nil {
			return err
		}
		id, err := nativeRPMQueryInfo(info, c.uid, c.gid, true)
		if err != nil || id != c.parentIDs[name] {
			return errors.Join(errors.New("RPM loader parent metadata changed"), err)
		}
		names, err := nativeRPMLoaderDirectoryNames(parent)
		if err != nil || !reflect.DeepEqual(names, c.membership[name]) {
			return errors.Join(errors.New("RPM loader directory membership changed"), err)
		}
	}
	for name, alias := range c.aliases {
		if err := c.checkAlias(name, alias); err != nil {
			return err
		}
	}
	if err := c.absentInputs(); err != nil {
		return err
	}
	if err := c.checkFile("/usr/bin/rpm", c.entry, c.entryImage); err != nil {
		return err
	}
	for name, file := range c.borrowed {
		if err := c.checkFile(name, file, c.images[name]); err != nil {
			return err
		}
	}
	return watch.events()
}

func (c *nativeRPMCLILoaderCustody) Revalidate(ctx context.Context) error {
	if c == nil || c.consumer == nil || c.root != "/" || c.uid != 0 || c.gid != 0 {
		return errors.New("RPM loader inspection is not attached to native consumer custody")
	}
	if err := c.consumer.Revalidate(ctx); err != nil {
		return err
	}
	for name, file := range c.borrowed {
		if c.consumer.runtime[name] != file {
			return errors.New("RPM loader borrowed descriptor owner changed")
		}
	}
	return c.revalidateInputs(ctx)
}

func holdNativeRPMCLILoader(ctx context.Context, consumer *nativeRPMConsumerCustody) (_ *nativeRPMCLILoaderCustody, result error) {
	if consumer == nil || consumer.source == nil || consumer.source.root != "/" || consumer.state == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("RPM loader requires an actual native consumer")
	}
	if err := requireNativeRPMStateProof(consumer.state.ProofSHA256, consumer.state); err != nil {
		return nil, err
	}
	if err := consumer.Revalidate(ctx); err != nil {
		return nil, err
	}
	images := map[string]nativeRPMQueryImage{}
	for _, image := range consumer.state.Runtime {
		if _, duplicate := images[image.Path]; duplicate {
			return nil, errors.New("RPM runtime proof repeats a loader input path")
		}
		images[image.Path] = image
	}
	c, err := inspectRetainedNativeRPMLoader(ctx, "/", 0, 0, consumer.runtime, images)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	c.consumer = consumer
	if err := c.Revalidate(ctx); err != nil {
		return nil, err
	}
	return c, nil
}
