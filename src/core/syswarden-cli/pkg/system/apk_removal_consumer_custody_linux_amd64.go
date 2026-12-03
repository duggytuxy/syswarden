//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"syswarden-cli/config"
	"syswarden-cli/pkg/cronstate"

	"golang.org/x/sys/unix"
)

// This first connected phase retains actual publication and cron-writer locks
// under the original stopped native OFD. Image and process observations are
// finite observations only. The dormant path borrows exact activation absence
// under the original configuration lease. Execution fencing, service-manager custody, origin
// admission and authenticated mutation approval are deliberately not granted.
// There is no resume, retirement, hook acknowledgement or exclusion-token API.
type apkRemovalConsumerCustody struct {
	mu             sync.Mutex
	preparationMu  sync.Mutex
	preparation    *apkRemovalExecutionPreparation
	firstHook      *apkRemovalFirstHookKeeper
	owner          *apkRemovalConsumerCustody
	launch         *apkRemovalKeeperSupervisorLaunch
	kept           *apkRemovalKeeperStoppedLock
	source         *apkRemovalLaunchSource
	publication    *config.RemovalPublication
	absence        *config.ActivationAbsence
	configuration  *apkRemovalConfigurationTransfer
	cron           *cronstate.WriterLease
	images         apkRemovalConsumerImages
	failed, closed bool
	closeErr       error
}

// Every owner returned after claiming the original launch must survive any
// error until actual native/supervisor/adopted-child reaping. No error path
// releases a partially acquired publication or scheduling lock here.
func holdAPKRemovalConsumerCustody(ctx context.Context, launch *apkRemovalKeeperSupervisorLaunch, kept *apkRemovalKeeperStoppedLock) (*apkRemovalConsumerCustody, error) {
	if ctx == nil || launch == nil || launch.state == nil || kept == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK consumer custody requires its original root keeper owners")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK consumer custody requires a finite deadline")
	}
	if err := kept.Revalidate(ctx); err != nil {
		return nil, err
	}
	c := &apkRemovalConsumerCustody{launch: launch, kept: kept, source: launch.source, failed: true}
	c.owner = c
	launch.state.mu.Lock()
	if launch.state.owner != launch || launch.state.nativeLockOwner != kept || launch.state.consumerOwner != nil || launch.state.closed || launch.state.failed || kept.launch != launch || c.source == nil || c.source.launch != launch {
		launch.state.mu.Unlock()
		return nil, errors.New("APK consumer custody cannot adopt or repeat another original launch")
	}
	launch.state.consumerOwner = c
	launch.state.mu.Unlock()
	var err error
	c.publication, err = config.HoldRemovalPublication(ctx)
	if err != nil {
		return c, err
	}
	c.cron, err = cronstate.AcquireWriterLeaseRetainingFailure("/", 0, 0)
	if err != nil {
		return c, err
	}
	c.absence, err = c.publication.BorrowActivationAbsence(ctx)
	if err != nil {
		return c, err
	}
	c.images, err = observeAPKRemovalSourceConsumerImages(ctx, c.source)
	if err != nil {
		return c, err
	}
	c.failed = false
	if err := c.Revalidate(ctx); err != nil {
		return c, err
	}
	return c, nil
}

func (c *apkRemovalConsumerCustody) original() bool {
	if c == nil || c.owner != c || c.launch == nil || c.launch.state == nil || c.kept == nil || c.source == nil {
		return false
	}
	c.launch.state.mu.Lock()
	defer c.launch.state.mu.Unlock()
	return c.launch.state.owner == c.launch && c.launch.state.consumerOwner == c && c.launch.state.nativeLockOwner == c.kept && c.launch.source == c.source && c.source.launch == c.launch && c.kept.launch == c.launch
}

func (c *apkRemovalConsumerCustody) Revalidate(ctx context.Context) (result error) {
	if c == nil {
		return errors.New("APK consumer custody is absent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.original() || c.failed || c.closed || ctx == nil || c.publication == nil || c.cron == nil || c.absence == nil {
		return errors.New("APK consumer custody is not its original usable owner")
	}
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	if err := c.revalidateNativePreparation(ctx); err != nil {
		return err
	}
	if err := c.publication.Revalidate(ctx); err != nil {
		return err
	}
	if err := c.absence.Revalidate(ctx); err != nil {
		return err
	}
	if err := c.cron.Validate(); err != nil {
		return err
	}
	if c.preparation != nil && c.preparation.hasTemporaryLease() {
		return errors.New("APK consumer scan cannot reopen an image during its original temporary write lease")
	}
	if err := scanAPKRemovalConsumers(ctx, c.images); err != nil {
		return err
	}
	return errors.Join(c.publication.Revalidate(ctx), c.absence.Revalidate(ctx), c.cron.Validate(), c.revalidateNativePreparation(ctx))
}

func (c *apkRemovalConsumerCustody) Closed() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.original() && c.closed
}

// The caller first closes the actual original family, including adopted
// children, using the launch's real abort/reaping loop. Serialized records and
// copied owners cannot release these original locks. No restore effect occurs.
func (c *apkRemovalConsumerCustody) CloseAfterReaping(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.original() {
		return errors.New("copied APK consumer custody cannot close original locks")
	}
	if c.closed {
		return c.closeErr
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("APK consumer closure requires a fresh live context")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK consumer closure requires a finite deadline")
	}
	c.launch.state.mu.Lock()
	reaped := c.launch.state.abortAttempted && c.launch.state.childrenReaped && c.launch.state.closed
	c.launch.state.mu.Unlock()
	c.kept.mu.Lock()
	closedLock := c.kept.owner == c.kept && c.kept.closed
	c.kept.mu.Unlock()
	if !reaped || !closedLock {
		return errors.New("APK consumer closure precedes actual original family reaping")
	}
	if c.firstHook != nil {
		if err := c.firstHook.closeAfterReaping(ctx, c); err != nil {
			return err
		}
	}
	var preparationErr error
	if c.preparation != nil {
		// The original preparation has its own durable terminal and manager
		// closure. Do not release unrelated publication or cron custody first.
		preparationErr = c.preparation.closeAfterReaping(ctx, c)
		if preparationErr != nil && !c.preparation.closed {
			return preparationErr
		}
	}
	transferErr := c.configuration.closeAfterReaping(c)
	if c.configuration != nil && !c.configuration.closed {
		return errors.Join(preparationErr, transferErr)
	}
	c.closeErr = errors.Join(preparationErr, transferErr, c.cron.Close(), c.publication.Close())
	c.closed = true
	return c.closeErr
}

// The original authenticated archive supplies the finite fixed image hashes.
// Matching installed bytes does not establish installed origin or deletion
// ownership. Optional absent companions stay absent during the strict scan.
func observeAPKRemovalSourceConsumerImages(ctx context.Context, source *apkRemovalLaunchSource) (apkRemovalConsumerImages, error) {
	var images apkRemovalConsumerImages
	if source == nil {
		return images, errors.New("APK consumer images require the original signed source")
	}
	if err := source.check(ctx); err != nil {
		return images, err
	}
	inventory, err := source.sealedArchive.inventoryCopy(ctx)
	if err != nil {
		return images, err
	}
	roles := []struct {
		path     string
		image    *nativeActivationRuntimeFile
		optional bool
	}{
		{qualificationPackageCLIPath, &images.CLI, false},
		{"opt/syswarden/bin/syswarden-tui", &images.TUI, true},
		{nativeActivationCorePath, &images.Core, true},
	}
	for _, role := range roles {
		found := 0
		for _, member := range inventory {
			if member.Path != role.path || member.Stream != "apk-data" {
				continue
			}
			found++
			*role.image, err = observeAPKRemovalConsumerImageAt("/", member, 0, 0, role.optional)
			if err != nil {
				return images, err
			}
		}
		if found != 1 {
			return images, errors.New("APK consumer image is not one exact signed payload member")
		}
	}
	return images, source.check(ctx)
}

func observeAPKRemovalConsumerImageAt(host string, member apkTransitionMember, uid, gid uint32, optional bool) (_ nativeActivationRuntimeFile, result error) {
	var empty nativeActivationRuntimeFile
	if !filepath.IsAbs(host) || filepath.Clean(host) != host || member.Stream != "apk-data" || member.Directory || !validSHA256(member.SHA256) || member.Size <= 0 || member.Size > maximumAPKExecutionHelperBytes || member.Mode != 0750 || (member.Path != qualificationPackageCLIPath && member.Path != "opt/syswarden/bin/syswarden-tui" && member.Path != nativeActivationCorePath) || optional && member.Path == qualificationPackageCLIPath {
		return empty, errors.New("APK consumer image lacks its fixed signed member binding")
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	// Descend one protected component at a time, never following a symlink.
	for _, part := range []string{"opt", "syswarden", "bin"} {
		before, err := root.Lstat(part)
		if err != nil {
			return empty, err
		}
		st, ok := before.Sys().(*syscall.Stat_t)
		if !ok || !before.IsDir() || before.Mode().Perm()&0022 != 0 || st.Uid != uid || st.Gid != gid {
			return empty, errors.New("APK consumer image ancestry is unsafe")
		}
		child, err := root.OpenRoot(part)
		if err != nil {
			return empty, err
		}
		opened, openErr := child.Stat(".")
		after, afterErr := root.Lstat(part)
		closeErr := root.Close()
		root = child
		if openErr != nil || afterErr != nil || closeErr != nil || !os.SameFile(before, opened) || !os.SameFile(before, after) || before.Mode() != after.Mode() {
			return empty, errors.Join(errors.New("APK consumer image ancestry changed"), openErr, afterErr, closeErr)
		}
	}
	name := filepath.Base(member.Path)
	before, err := root.Lstat(name)
	if optional && errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || st.Mode != syscall.S_IFREG|uint32(member.Mode) || st.Uid != uid || st.Gid != gid || st.Nlink != 1 {
		return empty, errors.New("APK consumer image metadata differs from its signed fixed path")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return empty, err
	}
	actual, readErr := historicalNativeFile(file)
	closeErr := file.Close()
	after, statErr := root.Lstat(name)
	if readErr != nil || closeErr != nil || statErr != nil || !os.SameFile(before, after) || actual.Identity != apkTransitionStat(st) || actual.SHA256 != member.SHA256 || actual.Identity.Size != member.Size {
		return empty, errors.Join(errors.New("APK consumer image differs from signed original bytes and identity"), readErr, closeErr, statErr)
	}
	afterStat, ok := after.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(afterStat) != actual.Identity {
		return empty, errors.New("APK consumer image changed after reading")
	}
	return actual, nil
}
