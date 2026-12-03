//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
)

// The same original keeper retains these immutable bytes while its original
// native OFD remains continuously held. This is an installed-registration
// baseline, not complete origin evidence, exclusion, recovery or resume power.
// No constructor or descriptor accessor can reconstruct it from saved data.
type apkRemovalStoppedOriginal struct {
	owner                          *apkRemovalKeeperStoppedLock
	source                         *apkRemovalLaunchSource
	consumers                      *apkRemovalConsumerCustody
	snapshot                       *os.File
	binding                        apkRemovalSnapshotBinding
	digest                         string
	world, database                apkLauncherPayloadFile
	ready                          bool
	transferAttempted, transferred bool
}

// The actual keeper role calls this after consumer custody and before its held
// response. A claimed failure retains this object and any sealed descriptor on
// the same keeper until actual original reaping. There is no new durable store,
// native-lock duplicate, packet grant or mutation in this phase.
func (c *apkRemovalKeeperStoppedLock) RetainOriginalSnapshot(ctx context.Context, consumers *apkRemovalConsumerCustody) (result error) {
	if c == nil || ctx == nil || consumers == nil {
		return errors.New("APK original snapshot requires original keeper and consumer custody")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK original snapshot requires a finite deadline")
	}
	// Consumer revalidation calls kept.Revalidate. Never hold kept.mu across it.
	if err := consumers.Revalidate(ctx); err != nil {
		return err
	}
	if err := c.retainOriginalSnapshot(ctx, consumers); err != nil {
		return err
	}
	if err := consumers.Revalidate(ctx); err != nil {
		c.mu.Lock()
		c.failed = true
		c.mu.Unlock()
		return err
	}
	return nil
}

func (c *apkRemovalKeeperStoppedLock) retainOriginalSnapshot(ctx context.Context, consumers *apkRemovalConsumerCustody) (result error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != c || !c.hasOriginalClaim() || c.failed || c.closed || !c.sent || !c.nativeBound || c.originalAttempted || c.original != nil || c.launch == nil || c.launch.source == nil || consumers == nil || consumers.owner != consumers || consumers.kept != c || consumers.launch != c.launch || consumers.source != c.launch.source || !consumers.original() {
		return errors.New("APK original snapshot claim is one-shot and original-owner only")
	}
	c.originalAttempted = true
	o := &apkRemovalStoppedOriginal{owner: c, source: c.launch.source, consumers: consumers}
	c.original = o
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	if _, err := c.revalidate(ctx); err != nil {
		return err
	}
	source := o.source
	if err := source.check(ctx); err != nil {
		return err
	}
	selected := source.selected
	if source.original == nil || source.original.version != selected.InstalledVersion || source.original.target.packageName != selected.PackageName || c.launch.selected != selected || c.offer.BootID != source.boot || c.offer.Supervisor != c.launch.supervisor || c.offer.Supervisor.Executable != source.sourceIdentity {
		return errors.New("APK original snapshot selection differs from its retained signed launch")
	}
	checksum, err := readAuthenticatedAPKRegistrationChecksum(ctx, source.archive)
	if err != nil || checksum != selected.APKChecksum || !validAPKRetentionChecksum(checksum) {
		return errors.Join(errors.New("APK original registration differs from the retained signed archive"), err)
	}
	o.binding = apkRemovalSnapshotBinding{Selected: selected, BootID: c.offer.BootID, PID: c.offer.Supervisor.PID, StartTicks: c.offer.Supervisor.Start, CLISHA256: source.sourceIdentity.SHA256}
	if err := validateAPKRemovalSnapshotBinding(o.binding); err != nil {
		return err
	}
	var world, database []byte
	o.world, world, o.database, database, err = readAPKRemovalStoppedOriginalState(ctx, c.lock.named.root)
	if err != nil {
		return err
	}
	// Existing v1 requires exactly the healthy signed selected registration and
	// its checksum-pinned local-archive world entry. Plain names remain refused.
	o.snapshot, o.digest, err = sealAPKRemovalOriginalSnapshot(o.binding, world, database)
	if err != nil {
		return err
	}
	if err := o.checkState(ctx, c.lock.named.root); err != nil {
		return err
	}
	if _, err := c.revalidate(ctx); err != nil {
		return err
	}
	o.ready = true
	return nil
}

// Bounded protected reads are shared with metadata-stability tests. These bytes
// alone supply no ownership or lock authority; the actual caller above owns it.
func readAPKRemovalStoppedOriginalState(ctx context.Context, root *os.Root) (worldFile apkLauncherPayloadFile, world []byte, databaseFile apkLauncherPayloadFile, database []byte, result error) {
	worldFile, world, result = apkLauncherReadFile(ctx, root, "etc/apk/world", apkRemovalSnapshotWorldLimit, 0, true)
	if result != nil {
		return
	}
	databaseFile, database, result = apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, 0, true)
	return
}

func (o *apkRemovalStoppedOriginal) checkState(ctx context.Context, root *os.Root) error {
	if o == nil || o.snapshot == nil || !validSHA256(o.digest) {
		return errors.New("APK original snapshot has no retained sealed bytes")
	}
	original, err := readAPKRemovalOriginalSnapshot(o.snapshot, o.digest, o.binding)
	if err != nil {
		return err
	}
	worldFile, world, databaseFile, database, err := readAPKRemovalStoppedOriginalState(ctx, root)
	if err != nil || worldFile != o.world || databaseFile != o.database || !bytes.Equal(world, original.World) || !bytes.Equal(database, original.Database) {
		return errors.Join(errors.New("APK original native state changed while held by its original keeper"), err)
	}
	return ctx.Err()
}

// Called inside kept.Revalidate, including when consumer.Revalidate invokes it.
// Do not recurse into consumer.Revalidate or acquire its mutex here. Association
// uses the original launch claim; consumer lifetime remains its own obligation.
func (o *apkRemovalStoppedOriginal) revalidate(ctx context.Context, c *apkRemovalKeeperStoppedLock) error {
	if o == nil || !o.ready || o.owner != c || c.original != o || !c.originalAttempted || o.source != c.launch.source || o.consumers == nil || o.consumers.kept != c || o.consumers.source != o.source || !o.consumers.original() || o.binding.Selected != o.source.selected || o.binding.BootID != c.offer.BootID || o.binding.PID != c.offer.Supervisor.PID || o.binding.StartTicks != c.offer.Supervisor.Start || o.binding.CLISHA256 != c.offer.Supervisor.Executable.SHA256 {
		return errors.New("APK original snapshot lost its same-keeper source and consumer binding")
	}
	return o.checkState(ctx, c.lock.named.root)
}

func (o *apkRemovalStoppedOriginal) closeAfterReaping(c *apkRemovalKeeperStoppedLock) error {
	if o == nil {
		return nil
	}
	if o.owner != c || c.original != o || !c.closed {
		return errors.New("APK original snapshot closure lacks original reaping custody")
	}
	if o.snapshot == nil {
		return nil
	}
	file := o.snapshot
	o.snapshot = nil
	return file.Close()
}
