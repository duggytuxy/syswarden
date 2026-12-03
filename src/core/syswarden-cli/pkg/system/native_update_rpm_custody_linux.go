//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"

	"golang.org/x/sys/unix"
)

// A private process-owned resource, never serialized as execution authority.
// Source database locks remain held until a separately admitted native guard
// can take responsibility for the authorized RPM write set.
type nativeRPMConsumerCustody struct {
	startup           *nativeRPMStartupCustody
	loader            *nativeRPMCLILoaderCustody
	guardLock         *os.File
	guardLockIdentity nativeRPMQueryIdentity
	source            *nativeRPMQuerySource
	state             *nativeRPMStateObservation
	runtime           map[string]*os.File
	parents           map[string]*pinnedServiceDirectory
	watch             int
	closed            bool
}

func (c *nativeRPMConsumerCustody) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	// The loader owns its entry, aliases and watches, but borrows runtime FDs.
	// Close its owned resources before the consumer releases those borrowed FDs.
	err := c.loader.Close()
	for _, f := range c.runtime {
		err = errors.Join(err, f.Close())
	}
	for _, d := range c.parents {
		err = errors.Join(err, closeAPKExecutionDirectory(d))
	}
	if c.watch >= 0 {
		err = errors.Join(err, unix.Close(c.watch))
	}
	err = errors.Join(err, c.source.close(), c.startup.Close())
	if c.guardLock != nil {
		err = errors.Join(err, c.guardLock.Close())
	}
	return err
}

func (c *nativeRPMConsumerCustody) events() error {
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
			return errors.New("retained RPM runtime or configuration membership changed")
		}
		return errors.New("retained RPM runtime watch became unavailable")
	}
}

func (c *nativeRPMConsumerCustody) Revalidate(ctx context.Context) error {
	if c == nil || c.closed || c.source == nil || c.state == nil || ctx == nil {
		return errors.New("RPM consumer custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.guardLock != nil {
		identity, err := nativeRPMGuardLockIdentity(c.guardLock)
		if err != nil || identity != c.guardLockIdentity {
			return errors.Join(errors.New("RPM reviewed native lock lost retained custody"), err)
		}
	}
	if c.startup != nil {
		if err := c.startup.Revalidate(ctx); err != nil {
			return err
		}
	}
	if err := c.source.revalidate(ctx); err != nil {
		return err
	}
	if err := c.events(); err != nil {
		return err
	}
	for name, d := range c.parents {
		expected, ok := c.state.RuntimeParents[name]
		if !ok {
			return errors.New("RPM runtime parent lacks observed identity")
		}
		info, err := d.file.Stat()
		if err != nil {
			return err
		}
		actual, err := nativeRPMQueryInfo(info, 0, 0, true)
		if err != nil || actual != expected {
			return errors.Join(errors.New("RPM retained runtime parent changed"), err)
		}
		if err := attestRetainedDirectoryParent(name, d, false); err != nil {
			return err
		}
	}
	for _, input := range c.state.Runtime {
		f := c.runtime[input.Path]
		if f == nil {
			return errors.New("RPM runtime file lost its retained descriptor")
		}
		before, err := f.Stat()
		if err != nil {
			return err
		}
		id, err := nativeRPMQueryRuntimeInfo(input.Path, before, 0, 0)
		if err != nil {
			return err
		}
		digest, err := nativeRPMQueryHash(f)
		if err != nil {
			return err
		}
		after, err := f.Stat()
		if err != nil {
			return err
		}
		final, err := nativeRPMQueryRuntimeInfo(input.Path, after, 0, 0)
		if err != nil {
			return err
		}
		named, err := os.Lstat(input.Path)
		if err != nil || !os.SameFile(after, named) || id != final || id != input.Identity || digest != input.SHA256 {
			return errors.Join(errors.New("RPM runtime bytes or identity changed under custody"), err)
		}
	}
	return c.events()
}

func holdNativeRPMConsumer(ctx context.Context, plan *nativeUpdatePreparation) (_ *nativeRPMConsumerCustody, result error) {
	requests, err := nativeRPMRequests(plan)
	if err != nil {
		return nil, err
	}
	source, err := holdNativeRPMQuerySource(ctx, "/", 0, 0)
	if err != nil {
		return nil, err
	}
	c := newNativeRPMConsumerCustody(source)
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return nil, err
	}
	if err := source.retainPackages(ctx, requests, keys); err != nil {
		return nil, err
	}
	state, err := observeNativeRPMStateWithSource(ctx, source)
	if err != nil {
		return nil, err
	}
	if err := c.retainObservedRuntime(ctx, plan, state); err != nil {
		return nil, err
	}
	return c, nil
}

func newNativeRPMConsumerCustody(source *nativeRPMQuerySource) *nativeRPMConsumerCustody {
	return &nativeRPMConsumerCustody{source: source, runtime: map[string]*os.File{}, parents: map[string]*pinnedServiceDirectory{}, watch: -1}
}

// Bind the runtime and repeat the confined observation under the original
// database exclusion. Both preflight and retained preparation use this proof.
func (c *nativeRPMConsumerCustody) retainObservedRuntime(ctx context.Context, plan *nativeUpdatePreparation, state *nativeRPMStateObservation) error {
	headers, err := nativeRPMPreparedHeaders(state, plan)
	if err != nil {
		return err
	}
	if len(plan.RPMHeaders) != 0 && !reflect.DeepEqual(headers, plan.RPMHeaders) {
		return errors.New("fresh RPM package headers differ from preparation")
	}
	c.state = state
	c.watch, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	parents := make([]string, 0, len(state.RuntimeParents))
	for name := range state.RuntimeParents {
		parents = append(parents, name)
	}
	sort.Strings(parents)
	for _, name := range parents {
		if filepath.Clean(name) != name || !filepath.IsAbs(name) {
			return errors.New("RPM runtime parent is not canonical")
		}
		d, err := openExistingPinnedServiceDirectory(name)
		if err != nil {
			return err
		}
		c.parents[name] = d
		if _, err := unix.InotifyAddWatch(c.watch, fmt.Sprintf("/proc/self/fd/%d", d.fd), unix.IN_ATTRIB|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ONLYDIR); err != nil {
			return err
		}
	}
	for _, input := range state.Runtime {
		f, err := os.OpenFile(input.Path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		c.runtime[input.Path] = f
	}
	if err := c.Revalidate(ctx); err != nil {
		return err
	}
	// Establish that the same verifier observes the same bytes while the runtime
	// descriptors and membership watches are already retained, not afterward.
	fresh, err := observeNativeRPMStateWithSource(ctx, c.source)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(fresh, state) {
		return errors.New("RPM observation changed while acquiring live runtime custody")
	}
	return c.Revalidate(ctx)
}
