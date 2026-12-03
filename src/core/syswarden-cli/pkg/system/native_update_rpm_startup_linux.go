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

	"golang.org/x/sys/unix"
)

// This census is separate from the unchanged v4 query proof. In particular,
// observing these files does not assert that a loader/plugin call path has
// been admitted. Native authorization requires that additional admission.
type nativeRPMStartupContract struct {
	Schema        string                            `json:"schema"`
	RuntimeSHA256 string                            `json:"runtime_sha256"`
	Files         map[string]nativeRPMQueryImage    `json:"files"`
	Absent        map[string]bool                   `json:"absent"`
	Parents       map[string]nativeRPMQueryIdentity `json:"parents"`
	Directories   map[string][]string               `json:"directories"`
	SHA256        string                            `json:"sha256"`
}

type nativeRPMStartupCustody struct {
	contract   *nativeRPMStartupContract
	files      map[string]*os.File
	parents    map[string]*pinnedServiceDirectory
	entryELF   *nativeRPMELFInputs
	entryCache []nativeRPMLoaderCacheInput
	watch      int
	bytes      int64
	closed     bool
}

func nativeRPMStartupTrees() []string {
	return []string{"/usr/lib/rpm", "/etc/rpm", "/usr/lib64/rpm-plugins", "/etc/popt.d"}
}
func nativeRPMStartupForbidden() []string {
	// Pinned rpmGlobPath leaves tilde literal when HOME is absent. The guard
	// binds cwd to root and refuses /~ as well as root customization files.
	// No alternate popt alias, executable, macro or loader preload is admitted.
	return []string{"/etc/popt", "/etc/rpmrc", "/root/.popt", "/root/.rpmrc", "/root/.rpmmacros", "/etc/ld.so.preload", "/~"}
}

func (c *nativeRPMStartupCustody) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	var err error
	for _, file := range c.files {
		err = errors.Join(err, file.Close())
	}
	for _, directory := range c.parents {
		err = errors.Join(err, closeAPKExecutionDirectory(directory))
	}
	if c.watch >= 0 {
		err = errors.Join(err, unix.Close(c.watch))
		c.watch = -1
	}
	return err
}

func (c *nativeRPMStartupCustody) events() error {
	var buffer [16384]byte
	for {
		n, err := unix.Read(c.watch, buffer[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return nil
		}
		if err != nil {
			return err
		}
		if n > 0 {
			return errors.New("RPM startup inputs or their membership changed")
		}
		return errors.New("RPM startup input watch closed")
	}
}

func (c *nativeRPMStartupCustody) parent(name string) (*pinnedServiceDirectory, error) {
	if held := c.parents[name]; held != nil {
		return held, nil
	}
	if len(c.parents) >= 1024 || !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, errors.New("RPM startup directory exceeds its canonical bound")
	}
	if name != "/" {
		if _, err := c.parent(filepath.Dir(name)); err != nil {
			return nil, err
		}
	}
	directory, err := openExistingPinnedServiceDirectory(name)
	if err != nil {
		return nil, err
	}
	c.parents[name] = directory
	mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ONLYDIR)
	if _, err := unix.InotifyAddWatch(c.watch, fmt.Sprintf("/proc/self/fd/%d", directory.fd), mask); err != nil {
		return nil, err
	}
	info, err := directory.file.Stat()
	if err != nil {
		return nil, err
	}
	identity, err := nativeRPMQueryInfo(info, 0, 0, true)
	if err != nil {
		return nil, err
	}
	c.contract.Parents[name] = identity
	return directory, nil
}

func (c *nativeRPMStartupCustody) absent(name string) error {
	parent, err := c.parent(filepath.Dir(name))
	if err != nil {
		return err
	}
	if _, err := parent.root.Lstat(filepath.Base(name)); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("RPM startup customization is not admitted: "+name), err)
	}
	c.contract.Absent[name] = true
	return nil
}

func (c *nativeRPMStartupCustody) file(name string) error {
	if _, exists := c.contract.Files[name]; exists {
		return nil
	}
	if len(c.files) >= 1024 {
		return errors.New("RPM startup file inventory exceeds its bound")
	}
	parent, err := c.parent(filepath.Dir(name))
	if err != nil {
		return err
	}
	file, err := parent.root.OpenFile(filepath.Base(name), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	c.files[name] = file
	before, err := file.Stat()
	if err != nil {
		return err
	}
	identity, err := nativeRPMQueryInfo(before, 0, 0, false)
	if err != nil {
		return err
	}
	c.bytes += identity.Size
	if c.bytes > nativeRPMQueryLimit {
		return errors.New("RPM startup aggregate exceeds its byte bound")
	}
	digest, err := nativeRPMQueryHash(file)
	if err != nil {
		return err
	}
	c.contract.Files[name] = nativeRPMQueryImage{name, identity, digest}
	return nil
}

func nativeRPMStartupNames(directory *pinnedServiceDirectory) ([]string, error) {
	file, err := directory.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := file.Readdirnames(1025)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 1024 {
		return nil, errors.New("RPM startup directory membership exceeds its bound")
	}
	sort.Strings(names)
	return names, nil
}

func (c *nativeRPMStartupCustody) tree(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	directory, err := c.parent(name)
	if err != nil {
		return err
	}
	names, err := nativeRPMStartupNames(directory)
	if err != nil {
		return err
	}
	c.contract.Directories[name] = names
	for _, child := range names {
		info, err := directory.root.Lstat(child)
		if err != nil {
			return err
		}
		exact := filepath.Join(name, child)
		if info.IsDir() {
			if err := c.tree(ctx, exact); err != nil {
				return err
			}
		} else if info.Mode().IsRegular() {
			if err := c.file(exact); err != nil {
				return err
			}
		} else {
			return errors.New("RPM startup tree has a linked or special input")
		}
	}
	return nil
}

func holdNativeRPMStartup(ctx context.Context, state *nativeRPMStateObservation) (_ *nativeRPMStartupCustody, result error) {
	if ctx == nil || state == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("RPM startup census lacks protected native evidence")
	}
	if err := requireNativeRPMStateProof(state.ProofSHA256, state); err != nil {
		return nil, err
	}
	c := &nativeRPMStartupCustody{contract: &nativeRPMStartupContract{Schema: "syswarden-rpm-startup-census/v1", RuntimeSHA256: state.RuntimeSHA256, Files: map[string]nativeRPMQueryImage{}, Absent: map[string]bool{}, Parents: map[string]nativeRPMQueryIdentity{}, Directories: map[string][]string{}}, files: map[string]*os.File{}, parents: map[string]*pinnedServiceDirectory{}, watch: -1}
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
	for _, name := range nativeRPMStartupForbidden() {
		if err := c.absent(name); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"/usr/bin/rpm", "/etc/ld.so.cache"} {
		if err := c.file(name); err != nil {
			return nil, err
		}
	}
	// Read the actual retained entry descriptor. This refusal checks its native
	// startup requirements; it does not yet resolve or retain its dependencies.
	c.entryELF, err = readNativeRPMELFInputs(c.files["/usr/bin/rpm"], c.contract.Files["/usr/bin/rpm"].Identity.Size)
	if err != nil {
		return nil, err
	}
	if c.entryELF.Interpreter != "/lib64/ld-linux-x86-64.so.2" {
		return nil, errors.New("RPM startup entry lacks the admitted ELF interpreter")
	}
	c.entryCache, err = readNativeRPMLoaderCacheInputs(c.files["/etc/ld.so.cache"], c.contract.Files["/etc/ld.so.cache"].Identity.Size, c.entryELF.Needed)
	if err != nil {
		return nil, err
	}
	for _, name := range nativeRPMStartupTrees() {
		if err := c.tree(ctx, name); err != nil {
			return nil, err
		}
	}
	// The pinned popt package owns this directory. An empty retained directory
	// preserves its native membership contract without admitting custom aliases.
	if len(c.contract.Directories["/etc/popt.d"]) != 0 {
		return nil, errors.New("RPM startup popt configuration directory is not empty")
	}
	// Preserve the unchanged v4 proof while binding both configuration trees.
	if err := validateNativeRPMStartupQueryOverlap(c.contract, state); err != nil {
		return nil, err
	}
	c.contract.SHA256, err = nativeRPMStartupDigest(c.contract)
	if err != nil {
		return nil, err
	}
	return c, c.Revalidate(ctx)
}

// The native query enumerates both trees completely. Require a bijection,
// including files added only to a resealed startup census.
func validateNativeRPMStartupQueryOverlap(startup *nativeRPMStartupContract, state *nativeRPMStateObservation) error {
	if startup == nil || state == nil {
		return errors.New("RPM startup lacks its complete query configuration")
	}
	inScope := func(name string) bool {
		return strings.HasPrefix(name, "/usr/lib/rpm/") || strings.HasPrefix(name, "/etc/rpm/")
	}
	expected := map[string]nativeRPMQueryImage{}
	for _, input := range state.Runtime {
		if inScope(input.Path) {
			if _, duplicate := expected[input.Path]; duplicate {
				return errors.New("RPM query configuration contains duplicate paths")
			}
			expected[input.Path] = input
		}
	}
	for name, input := range startup.Files {
		if inScope(name) {
			if original, ok := expected[name]; !ok || original != input {
				return errors.New("RPM startup configuration differs from full native proof")
			}
			delete(expected, name)
		}
	}
	if len(expected) != 0 {
		return errors.New("RPM startup configuration omits a native query input")
	}
	return nil
}

func nativeRPMStartupDigest(contract *nativeRPMStartupContract) (string, error) {
	if contract == nil {
		return "", errors.New("RPM startup census is absent")
	}
	copy := *contract
	copy.SHA256 = ""
	return nativeRPMStateDigest(copy)
}

func (c *nativeRPMStartupCustody) Revalidate(ctx context.Context) error {
	if c == nil || c.closed || c.watch < 0 || c.contract == nil || ctx == nil {
		return errors.New("RPM startup custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.events(); err != nil {
		return err
	}
	for name, directory := range c.parents {
		if err := attestRetainedDirectoryParent(name, directory, false); err != nil {
			return err
		}
		info, err := directory.file.Stat()
		if err != nil {
			return err
		}
		identity, err := nativeRPMQueryInfo(info, 0, 0, true)
		if err != nil || identity != c.contract.Parents[name] {
			return errors.Join(errors.New("RPM startup parent identity changed"), err)
		}
	}
	for name := range c.contract.Absent {
		if _, err := c.parents[filepath.Dir(name)].root.Lstat(filepath.Base(name)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("RPM startup gained an unapproved input"), err)
		}
	}
	for name, expected := range c.contract.Files {
		file := c.files[name]
		if file == nil {
			return errors.New("RPM startup file lost its retained descriptor")
		}
		before, err := file.Stat()
		if err != nil {
			return err
		}
		identity, err := nativeRPMQueryInfo(before, 0, 0, false)
		if err != nil || identity != expected.Identity {
			return errors.Join(errors.New("RPM startup retained identity changed"), err)
		}
		digest, err := nativeRPMQueryHash(file)
		if err != nil || digest != expected.SHA256 {
			return errors.Join(errors.New("RPM startup retained bytes changed"), err)
		}
		after, err := file.Stat()
		if err != nil {
			return err
		}
		final, err := nativeRPMQueryInfo(after, 0, 0, false)
		named, nameErr := c.parents[filepath.Dir(name)].root.Lstat(filepath.Base(name))
		if err != nil || nameErr != nil || final != identity || !os.SameFile(after, named) {
			return errors.Join(errors.New("RPM startup named input changed"), err, nameErr)
		}
	}
	for name, expected := range c.contract.Directories {
		actual, err := nativeRPMStartupNames(c.parents[name])
		if err != nil || !reflect.DeepEqual(actual, expected) {
			return errors.Join(errors.New("RPM startup directory membership changed"), err)
		}
	}
	return errors.Join(c.events(), ctx.Err())
}
