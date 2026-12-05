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
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalLoaderEdge struct {
	From      string `json:"from"`
	Needed    string `json:"needed"`
	Lookup    string `json:"lookup"`
	Canonical string `json:"canonical"`
}

type apkRemovalLoaderAlias struct {
	File     *os.File
	Identity apkTransitionIdentity
	Target   string
}

// This held census is not semantic admission or an exclusion lock. It retains
// exact files and search directories for the bounded musl profile and latches
// every observed change as a permanent refusal. An independently admitted
// runtime, the fixed native environment and actual mapped-file observation are
// still required. No constructor here runs a loader, launches APK or sends ACK.
// A single coordinator owns this object; its methods must not run concurrently.
type apkRemovalLoaderCustody struct {
	root           string
	inputsSHA256   string
	expected       map[string]nativeActivationRuntimeFile
	files          map[string]*os.File
	parents        map[string]*pinnedServiceDirectory
	parentIDs      map[string]apkTransitionIdentity
	membership     map[string][]string
	aliases        map[string]apkRemovalLoaderAlias
	absent         map[string]bool
	objects        map[string]*nativeLoaderELFInputs
	edges          []apkRemovalLoaderEdge
	watch          int
	closed, failed bool
}

func (c *apkRemovalLoaderCustody) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	var result error
	for _, f := range c.files {
		result = errors.Join(result, f.Close())
	}
	for _, a := range c.aliases {
		result = errors.Join(result, a.File.Close())
	}
	for _, d := range c.parents {
		result = errors.Join(result, closeAPKExecutionDirectory(d))
	}
	if c.watch >= 0 {
		result = errors.Join(result, unix.Close(c.watch))
		c.watch = -1
	}
	return result
}

func (c *apkRemovalLoaderCustody) parent(name string, optional bool) error {
	if c.parents[name] != nil {
		return nil
	}
	actual := nativeRPMQueryLogical(c.root, name)
	if name != "/" {
		p := c.parents[filepath.Dir(name)]
		if p == nil {
			return errors.New("APK loader parent chain is incomplete")
		}
		_, e := p.root.Lstat(filepath.Base(name))
		if optional && errors.Is(e, os.ErrNotExist) {
			c.absent[name] = true
			return nil
		}
		if e != nil {
			return e
		}
	}
	d, e := openExistingPinnedServiceDirectory(actual)
	if e != nil {
		return e
	}
	c.parents[name] = d
	mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ONLYDIR)
	if _, e = unix.InotifyAddWatch(c.watch, fmt.Sprintf("/proc/self/fd/%d", d.fd), mask); e != nil {
		return e
	}
	info, e := d.file.Stat()
	if e != nil {
		return e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) {
		return errors.New("APK loader directory ownership differs")
	}
	c.parentIDs[name] = apkTransitionStat(st)
	c.membership[name], e = nativeRPMLoaderDirectoryNames(d)
	return e
}

func (c *apkRemovalLoaderCustody) requireAbsent(name string) error {
	p := c.parents[filepath.Dir(name)]
	if p == nil {
		return errors.New("APK loader absence lacks a held parent")
	}
	if _, e := p.root.Lstat(filepath.Base(name)); !errors.Is(e, os.ErrNotExist) {
		return errors.Join(errors.New("APK loader search override is present or unverifiable"), e)
	}
	c.absent[name] = true
	return nil
}

func (c *apkRemovalLoaderCustody) alias(name string) (string, error) {
	if a, ok := c.aliases[name]; ok {
		return a.Target, nil
	}
	p := c.parents[filepath.Dir(name)]
	if p == nil || len(c.aliases) >= 128 {
		return "", errors.New("APK loader alias exceeds its held bound")
	}
	fd, e := unix.Openat(p.fd, filepath.Base(name), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = unix.Close(fd)
		return "", errors.New("APK loader alias descriptor unavailable")
	}
	c.aliases[name] = apkRemovalLoaderAlias{File: f}
	info, e := f.Stat()
	if e != nil {
		return "", e
	}
	uid, gid, e := nativeRemovalEffectiveIDs()
	if e != nil {
		return "", e
	}
	if _, e = nativeRPMLoaderAliasInfo(info, uid, gid); e != nil {
		return "", e
	}
	target, e := nativeRPMLoaderReadlink(fd, "")
	if e != nil {
		return "", e
	}
	// Only a single same-directory basename alias is in this finite profile.
	if target == "" || target == "." || target == ".." || filepath.Base(target) != target || target == filepath.Base(name) || !apkRemovalRuntimePath("/"+target) {
		return "", errors.New("APK loader alias leaves its finite directory or repeats itself")
	}
	c.aliases[name] = apkRemovalLoaderAlias{f, apkTransitionStat(info.Sys().(*syscall.Stat_t)), target}
	return target, nil
}

func (c *apkRemovalLoaderCustody) checkFile(name string, f *os.File) error {
	wanted, ok := c.expected[name]
	p := c.parents[filepath.Dir(name)]
	if !ok || f == nil || p == nil {
		return errors.New("APK loader file lacks independent input or held parent")
	}
	info, e := f.Stat()
	if e != nil {
		return e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0022 != 0 ||
		int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) || apkTransitionStat(st) != wanted.Identity {
		return errors.New("APK loader file metadata differs from its protected input")
	}
	if _, e = unix.Fgetxattr(int(f.Fd()), "security.capability", nil); !errors.Is(e, unix.ENODATA) {
		return errors.Join(errors.New("APK loader file capabilities are not absent"), e)
	}
	raw, e := io.ReadAll(io.NewSectionReader(f, 0, info.Size()))
	if e != nil || int64(len(raw)) != info.Size() || apkTransitionDigest(raw) != wanted.SHA256 {
		return errors.Join(errors.New("APK loader file bytes differ from the independent input"), e)
	}
	after, e := f.Stat()
	if e != nil {
		return e
	}
	named, e := p.root.Lstat(filepath.Base(name))
	if e != nil || !os.SameFile(after, named) || named.Mode()&os.ModeSymlink != 0 || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != wanted.Identity {
		return errors.Join(errors.New("APK loader file name or identity changed"), e)
	}
	return nil
}

func (c *apkRemovalLoaderCustody) resolve(lookup string) (string, error) {
	p := c.parents[filepath.Dir(lookup)]
	if p == nil {
		return "", errors.New("APK loader lookup lacks a held directory")
	}
	info, e := p.root.Lstat(filepath.Base(lookup))
	if e != nil {
		return "", e
	}
	canonical := lookup
	if info.Mode()&os.ModeSymlink != 0 {
		target, e := c.alias(lookup)
		if e != nil {
			return "", e
		}
		canonical = filepath.Dir(lookup) + "/" + target
		info, e = p.root.Lstat(target)
		if e != nil {
			return "", e
		}
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("APK loader lookup is chained or special")
	}
	if _, ok := c.expected[canonical]; !ok {
		return "", errors.New("APK loader selected an independently unbound file")
	}
	if c.files[canonical] == nil {
		f, e := p.root.OpenFile(filepath.Base(canonical), os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if e != nil {
			return "", e
		}
		c.files[canonical] = f
	}
	if e = c.checkFile(canonical, c.files[canonical]); e != nil {
		return "", e
	}
	return canonical, nil
}

func (c *apkRemovalLoaderCustody) needed(name string) (string, string, error) {
	if name == "libc.musl-x86_64.so.1" {
		return "/lib/ld-musl-x86_64.so.1", "/lib/ld-musl-x86_64.so.1", nil
	}
	// musl treats these names as its own implementation before path search. The
	// finite profile supports the exact libc identity above, not additional aliases.
	for _, prefix := range []string{"libc.", "libpthread.", "librt.", "libm.", "libdl.", "libutil.", "libxnet."} {
		if strings.HasPrefix(name, prefix) {
			return "", "", errors.New("APK loader dependency uses an unsupported musl self alias")
		}
	}
	if !apkRemovalRuntimePath("/"+name) || filepath.Base(name) != name {
		return "", "", errors.New("APK loader dependency is not an exact basename")
	}
	for _, directory := range []string{"/lib", "/usr/local/lib", "/usr/lib"} {
		p := c.parents[directory]
		if p == nil {
			continue
		}
		lookup := directory + "/" + name
		_, e := p.root.Lstat(name)
		if errors.Is(e, os.ErrNotExist) {
			c.absent[lookup] = true
			continue
		}
		if e != nil {
			return "", "", e
		}
		canonical, e := c.resolve(lookup)
		return lookup, canonical, e
	}
	return "", "", errors.New("APK loader dependency has no bound search result")
}

// The caller supplies independently admitted file identities and bytes. This
// constructor does not create that authority from the files it just read.
// Unmerged /sbin and /lib directories, one-level library aliases and the default
// musl search roots are the only supported layout. Unsupported layouts refuse.
func inspectAPKRemovalLoader(ctx context.Context, root string, inputs []apkRemovalRuntimeBinding) (_ *apkRemovalLoaderCustody, result error) {
	if ctx == nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("APK loader census lacks its bounded host root")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	digest, e := apkRemovalRuntimeBindingsDigest(inputs)
	if e != nil {
		return nil, e
	}
	c := &apkRemovalLoaderCustody{root: root, inputsSHA256: digest, expected: map[string]nativeActivationRuntimeFile{}, files: map[string]*os.File{}, parents: map[string]*pinnedServiceDirectory{}, parentIDs: map[string]apkTransitionIdentity{}, membership: map[string][]string{}, aliases: map[string]apkRemovalLoaderAlias{}, absent: map[string]bool{}, objects: map[string]*nativeLoaderELFInputs{}, watch: -1}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	for _, input := range inputs {
		dir := filepath.Dir(input.Path)
		if input.Path != "/sbin/apk" && dir != "/lib" && dir != "/usr/lib" && dir != "/usr/local/lib" {
			return nil, errors.New("APK loader input lies outside its finite roots")
		}
		c.expected[input.Path] = input.File
	}
	c.watch, e = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if e != nil {
		return nil, e
	}
	for _, name := range []string{"/", "/etc", "/sbin", "/lib", "/usr", "/usr/lib"} {
		if e = c.parent(name, false); e != nil {
			return nil, e
		}
	}
	if e = c.parent("/usr/local", true); e != nil {
		return nil, e
	}
	if c.parents["/usr/local"] != nil {
		if e = c.parent("/usr/local/lib", true); e != nil {
			return nil, e
		}
	}
	if e = c.requireAbsent("/etc/ld-musl-x86_64.path"); e != nil {
		return nil, e
	}
	entry, e := c.resolve("/sbin/apk")
	if e != nil || entry != "/sbin/apk" {
		return nil, errors.Join(errors.New("APK loader entry is not the original canonical executable"), e)
	}
	interpreter, e := c.resolve("/lib/ld-musl-x86_64.so.1")
	if e != nil || interpreter != "/lib/ld-musl-x86_64.so.1" {
		return nil, errors.Join(errors.New("APK loader interpreter differs from its fixed native path"), e)
	}
	if c.expected[entry].Identity.Mode&0111 == 0 || c.expected[interpreter].Identity.Mode&0111 == 0 {
		return nil, errors.New("APK loader entry or interpreter is not executable")
	}
	c.edges = append(c.edges, apkRemovalLoaderEdge{entry, "PT_INTERP", interpreter, interpreter})
	queue := []string{entry, interpreter}
	for len(queue) > 0 {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		name := queue[0]
		queue = queue[1:]
		if c.objects[name] != nil {
			continue
		}
		object, e := readNativeAPKELFInputs(c.files[name], c.expected[name].Identity.Size)
		if e != nil {
			return nil, e
		}
		if name == entry {
			if object.Interpreter != interpreter || object.SONAME != "" {
				return nil, errors.New("APK loader entry has an unsupported interpreter or SONAME")
			}
		} else if object.Interpreter != "" {
			return nil, errors.New("APK loader dependency contains another interpreter")
		}
		c.objects[name] = object
		for _, needed := range object.Needed {
			if len(c.edges) >= 1024 {
				return nil, errors.New("APK loader dependency graph exceeds its bound")
			}
			lookup, canonical, e := c.needed(needed)
			if e != nil {
				return nil, e
			}
			c.edges = append(c.edges, apkRemovalLoaderEdge{name, needed, lookup, canonical})
			queue = append(queue, canonical)
		}
	}
	if len(c.objects) != len(c.expected) {
		return nil, errors.New("APK loader runtime inventory contains unselected or missing inputs")
	}
	for _, edge := range c.edges {
		if edge.Needed == "PT_INTERP" || edge.Needed == "libc.musl-x86_64.so.1" {
			continue
		}
		if c.objects[edge.Canonical].SONAME != edge.Needed {
			return nil, errors.New("APK loader dependency SONAME is outside the exact-name profile")
		}
	}
	if e = c.Revalidate(ctx); e != nil {
		return nil, e
	}
	return c, nil
}

func (c *apkRemovalLoaderCustody) Revalidate(ctx context.Context) (result error) {
	if c == nil || c.closed || c.failed || c.watch < 0 {
		return errors.New("APK loader custody is absent, closed or permanently refused")
	}
	c.failed = true
	if ctx == nil {
		return errors.New("APK loader revalidation lacks a context")
	}
	defer func() {
		if result == nil {
			c.failed = false
		}
	}()
	if e := ctx.Err(); e != nil {
		return e
	}
	watch := nativeRPMQuerySource{watch: c.watch}
	if e := watch.events(); e != nil {
		return e
	}
	for name, d := range c.parents {
		if e := attestRetainedDirectoryParent(nativeRPMQueryLogical(c.root, name), d, false); e != nil {
			return e
		}
		info, e := d.file.Stat()
		if e != nil {
			return e
		}
		if apkTransitionStat(info.Sys().(*syscall.Stat_t)) != c.parentIDs[name] {
			return errors.New("APK loader parent metadata changed")
		}
		names, e := nativeRPMLoaderDirectoryNames(d)
		if e != nil || !reflect.DeepEqual(names, c.membership[name]) {
			return errors.Join(errors.New("APK loader search membership changed"), e)
		}
	}
	for name := range c.absent {
		p := c.parents[filepath.Dir(name)]
		if p == nil {
			return errors.New("APK loader absent path lost its held parent")
		}
		if _, e := p.root.Lstat(filepath.Base(name)); !errors.Is(e, os.ErrNotExist) {
			return errors.Join(errors.New("APK loader missing search input appeared"), e)
		}
	}
	for name, a := range c.aliases {
		info, e := a.File.Stat()
		if e != nil {
			return e
		}
		p := c.parents[filepath.Dir(name)]
		named, e := p.root.Lstat(filepath.Base(name))
		if e != nil || !os.SameFile(info, named) || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != a.Identity {
			return errors.Join(errors.New("APK loader alias identity changed"), e)
		}
		held, e := nativeRPMLoaderReadlink(int(a.File.Fd()), "")
		if e != nil {
			return e
		}
		current, e := nativeRPMLoaderReadlink(p.fd, filepath.Base(name))
		if e != nil || held != a.Target || current != held {
			return errors.Join(errors.New("APK loader alias bytes changed"), e)
		}
	}
	for name, f := range c.files {
		if e := c.checkFile(name, f); e != nil {
			return e
		}
	}
	return watch.events()
}
