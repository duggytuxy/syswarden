//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

// A private owner keeps the same protected helpers and root alive until the
// process lease has closed. Fixed endpoint identities are rechecked on use;
// no caller-provided summary or environment hint selects a runtime target.
type sshProcessResources struct {
	root                        *os.File
	uid                         int
	tool                        *sshSystemctl
	daemon                      *pinnedSSHD
	bus                         *sshBusctl
	endpoint, busEndpoint       inventorySnapshot
	managerSocket, systemSocket *os.File
	startupRequired             bool
	imageCustody                *sshConfigurationCustody
}

func openSSHProcessResources(ctx context.Context, startup bool) (*sshProcessResources, error) {
	if ctx == nil || os.Geteuid() != 0 {
		return nil, ErrInventoryUnsafe
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	return ownSSHProcessResources(ctx, root, 0, startup)
}

// Ownership of root transfers even on failure. Only the fixed production
// opener above supplies the live root; isolated fixtures supply private roots.
func ownSSHProcessResources(ctx context.Context, root *os.File, uid int, startup bool) (_ *sshProcessResources, err error) {
	r := &sshProcessResources{root: root, uid: uid, startupRequired: startup}
	defer func() {
		if err != nil {
			err = errors.Join(err, r.Close())
		}
	}()
	if ctx == nil || root == nil || uid < 0 {
		return nil, ErrInventoryUnsafe
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.tool, err = openSSHSystemctl(root, uid)
	if err != nil {
		return nil, err
	}
	r.daemon, err = openSSHD(root, uid)
	if err != nil {
		return nil, err
	}
	r.endpoint, err = inspectSSHBusSocket(root, uid, true, &r.managerSocket)
	if err != nil {
		return nil, err
	}
	if startup {
		r.bus, err = openSSHBusctl(root, uid)
		if err != nil {
			return nil, err
		}
		r.busEndpoint, err = inspectSSHBusSocket(root, uid, false, &r.systemSocket)
		if err != nil {
			return nil, err
		}
	}
	helpers := map[string]sshHeldHelper{
		"/usr/bin/systemctl":      {r.tool.state, r.tool.digest},
		r.daemon.parent + "/sshd": {r.daemon.state, r.daemon.digest},
	}
	if r.bus != nil {
		helpers["/usr/bin/busctl"] = sshHeldHelper{r.bus.state, r.bus.digest}
	}
	r.imageCustody, err = pinSSHHelperCustody(ctx, r.root, r.uid, helpers)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(ctx.Err(), r.recheck()); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *sshProcessResources) Close() error {
	if r == nil {
		return nil
	}
	var err error
	if r.imageCustody != nil {
		err = r.imageCustody.Close()
		r.imageCustody = nil
	}
	for _, file := range []*os.File{r.systemSocket, r.managerSocket, r.busFile(), r.daemonFile(), r.toolFile(), r.root} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	r.bus, r.daemon, r.tool, r.root = nil, nil, nil, nil
	r.managerSocket, r.systemSocket = nil, nil
	return err
}

func (r *sshProcessResources) busFile() *os.File {
	if r.bus == nil {
		return nil
	}
	return r.bus.file
}

func (r *sshProcessResources) daemonFile() *os.File {
	if r.daemon == nil {
		return nil
	}
	return r.daemon.file
}

func (r *sshProcessResources) toolFile() *os.File {
	if r.tool == nil {
		return nil
	}
	return r.tool.file
}

func (r *sshProcessResources) recheck() error {
	if r == nil || r.root == nil || r.toolFile() == nil || r.daemonFile() == nil || r.managerSocket == nil || (r.startupRequired && (r.busFile() == nil || r.systemSocket == nil)) {
		return ErrInventoryClosed
	}
	type pinnedFile struct {
		file  *os.File
		state inventoryStamp
	}
	files := []pinnedFile{
		{r.tool.file, r.tool.state},
		{r.daemon.file, r.daemon.state},
		{r.managerSocket, r.endpoint.nodes["/run/systemd/private"]},
	}
	if r.bus != nil {
		files = append(files, pinnedFile{r.bus.file, r.bus.state}, pinnedFile{r.systemSocket, r.busEndpoint.nodes["/run/dbus/system_bus_socket"]})
	}
	for _, held := range files {
		var state unix.Stat_t
		if err := unix.Fstat(int(held.file.Fd()), &state); err != nil || stamp(state) != held.state {
			return errors.Join(ErrInventoryChanged, err)
		}
	}
	if r.bus != nil {
		current, err := readSSHSystemBusEndpoint(r.root, r.uid)
		if err != nil || !reflect.DeepEqual(r.busEndpoint, current) {
			return errors.Join(ErrInventoryChanged, err)
		}
		if err := recheckSSHPinnedHelper(r.root, r.uid, "/usr/bin/busctl", r.bus.file, r.bus.state, r.imageCustody); err != nil {
			return err
		}
	}
	current, err := readSSHSystemdEndpoint(r.root, r.uid)
	if err != nil || !reflect.DeepEqual(r.endpoint, current) {
		return errors.Join(ErrInventoryChanged, err)
	}
	return errors.Join(
		recheckSSHPinnedHelper(r.root, r.uid, "/usr/bin/systemctl", r.tool.file, r.tool.state, r.imageCustody),
		recheckSSHPinnedHelper(r.root, r.uid, r.daemon.parent+"/sshd", r.daemon.file, r.daemon.state, r.imageCustody))
}

func (r *sshProcessResources) startup(ctx context.Context, snapshot sshSystemdSnapshot, guard func() error) (StartupSummary, error) {
	if r == nil || !r.startupRequired || r.bus == nil || r.daemon == nil {
		return StartupSummary{}, ErrInventoryClosed
	}
	capture := func(ctx context.Context, unit string) (sshEnvironmentResult, error) {
		return captureSSHStartupEnvironment(ctx, unit, r.root, r.uid, r.bus.run, guard)
	}
	return observeSSHStartupEnvironment(ctx, snapshot, r.daemon.parent+"/sshd", r.bus.run, guard, capture)
}

// The process first proves its executable by a full descriptor hash. Only this
// live resource owner can then lend the matching installed-inode custody. The
// process closes before these resources; a closed or poisoned lease still fails.
func (r *sshProcessResources) bindProcess(pid int, group string, activation bool) (*sshProcessBinding, error) {
	if r == nil || r.daemon == nil || r.imageCustody == nil {
		return nil, ErrInventoryClosed
	}
	if err := r.recheck(); err != nil {
		return nil, err
	}
	binding, err := bindSSHProcessNamespaces(pid, r.uid, group, r.daemon.state, r.daemon.digest, activation)
	if err != nil {
		return nil, err
	}
	binding.imageCustody = r.imageCustody
	if err := errors.Join(r.recheck(), binding.checkExecutable()); err != nil {
		return nil, errors.Join(err, binding.Close())
	}
	return binding, nil
}
