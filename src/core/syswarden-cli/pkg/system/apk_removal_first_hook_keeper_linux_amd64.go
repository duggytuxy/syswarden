//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
)

var errAPKFirstHookCleanupConflict = errors.New("APK first-hook preserves a changed original cleanup object")

const apkRemovalFirstHookExchangeSchema = "syswarden-apk-removal-first-hook-exchange/v1"

type apkRemovalFirstHookExchange struct {
	Schema    string                      `json:"schema"`
	Operation string                      `json:"operation"`
	Binding   apkRemovalFirstHookBinding  `json:"binding"`
	Held      *apkRemovalFirstHookHeld    `json:"held,omitempty"`
	Refusal   *apkRemovalFirstHookRefusal `json:"refusal,omitempty"`
}

type apkRemovalFirstHookKeeper struct {
	owner                                                                     *apkRemovalFirstHookKeeper
	consumers                                                                 *apkRemovalConsumerCustody
	intent                                                                    apkRemovalFirstHookIntent
	binding                                                                   apkRemovalFirstHookBinding
	held                                                                      *apkRemovalFirstHookHeld
	directory, gateDirectory                                                  *pinnedServiceDirectory
	gate, bindingFile                                                         *os.File
	listener                                                                  *net.UnixListener
	socketIdentity                                                            apkTransitionIdentity
	nativeHandle, supervisorHandle, helperHandle                              *os.File
	consumed, ready, cleaned, failed                                          bool
	cleanupConflict                                                           bool
	lockReference                                                             *os.File
	runtimeParent                                                             *pinnedServiceDirectory
	rootCreated, gateCreated                                                  bool
	gateIdentity, bindingIdentity                                             apkTransitionIdentity
	socketRemoved, bindingRemoved, gateRemoved, rootRemoved, referencesClosed bool
}

func (c *apkRemovalConsumerCustody) advanceFirstHookPreparation(ctx context.Context) (result error) {
	if c == nil {
		return errors.New("APK first-hook preparation lacks original consumers")
	}
	c.preparationMu.Lock()
	defer c.preparationMu.Unlock()
	p := c.preparation
	if p == nil || !p.originalAbsent(c) || !p.applied || p.scope.Purpose != apkRemovalFirstHookPurpose || p.scope.FirstHook == nil || c.firstHook != nil || p.fencedReceipts != [3]bool{true, true, true} {
		return errors.New("APK first-hook requires the original complete three-image fence")
	}
	if err := p.validateAbsentStopped(ctx, c, true); err != nil {
		return err
	}
	if err := checkAPKRemovalPreparationWork(p.intent.record); err != nil {
		return err
	}
	f := &apkRemovalFirstHookKeeper{consumers: c}
	f.owner = f
	c.firstHook = f
	defer func() {
		if result != nil {
			f.failed = true
			p.retainAbsentFailure(c, result)
		}
	}()
	// This duplicate shares the already-held original description. It never
	// acquires a fresh flock and outlives the launch's normal stopped-lock close.
	lockFD, err := unix.FcntlInt(c.kept.lock.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f.lockReference = os.NewFile(uintptr(lockFD), "apk-first-hook-original-lock-reference")

	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	content, err := apkRemovalFirstHookGateBytes(c.launch.supervisor.PID)
	if err != nil {
		return err
	}
	hooksRaw, err := apkExecutionJSON(p.scope.FirstHook.Hooks)
	if err != nil {
		return err
	}
	f.intent = apkRemovalFirstHookIntent{Schema: apkRemovalFirstHookIntentSchema, Challenge: challenge, ScopeSHA256: p.scopeSHA256, SnapshotSHA256: c.kept.original.digest, Keeper: c.launch.keeper, Supervisor: c.launch.supervisor, Native: c.kept.offer.Native, GatePath: p.scope.FirstHook.GatePath, GateContent: content, BindingPath: apkRemovalFirstHookRoot + "/binding.json", SocketPath: apkRemovalFirstHookRoot + "/hook.sock", HooksBeforeSHA256: apkTransitionDigest(hooksRaw), DeadlineBootNano: p.intent.record.DeadlineBootNano, Repositories: &c.kept.offer.Repositories}
	if err := p.journal.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "first-hook-intent", Index: -1, FirstHookIntent: &f.intent}); err != nil {
		return err
	}
	if err := f.publish(ctx); err != nil {
		return err
	}
	if err := f.retainOriginalHandles(ctx, c); err != nil {
		return err
	}

	packet := apkRemovalFirstHookExchange{Schema: apkRemovalFirstHookExchangeSchema, Operation: "advance", Binding: f.binding}
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		return err
	}
	listener, err := f.listener.File()
	if err != nil {
		return err
	}
	defer listener.Close()
	// Consume the stopped keeper view before dispatch. A lost response cannot
	// resurrect it, restore through a guessed phase or release the original OFD.
	f.consumed = true
	c.kept.mu.Lock()
	c.kept.advanced = true
	c.kept.mu.Unlock()
	if err := sendAPKRemovalDispatchPacket(ctx, c.launch.socket, raw, []*os.File{listener}); err != nil {
		return err
	}
	response, err := receiveAPKRemovalDispatchPacketInventory(ctx, c.launch.socket, c.launch.supervisor, f.supervisorHandle, []int{0, 1})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, response.Close()) }()
	var value apkRemovalFirstHookExchange
	if err := decodeAPKTransitionJSON(response.raw, &value); err != nil {
		return err
	}
	if value.Operation == "refused" {
		if err := validateAPKRemovalFirstHookRefusal(value, packet, response.raw, len(response.files)); err != nil {
			return err
		}
		return &apkRemovalFirstHookRefusalError{refusal: *value.Refusal}
	}
	canonical, err := apkExecutionJSON(value)
	if err != nil || !bytes.Equal(canonical, response.raw) || value.Schema != packet.Schema || value.Operation != "held" || !reflect.DeepEqual(value.Binding, f.binding) || value.Held == nil || value.Refusal != nil || len(response.files) != 1 {
		return errors.Join(errors.New("APK first-hook response differs from the original consumed phase"), err)
	}
	f.helperHandle, response.files = response.files[0], nil
	f.held = value.Held
	if err := f.validateHeldData(); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, f.helperHandle, f.held.Observation.Peer.Helper); err != nil {
		return err
	}
	f.ready = true
	if err := f.revalidate(ctx); err != nil {
		return err
	}
	if err := p.journal.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "first-hook-held", Index: -1, FirstHookHeld: f.held}); err != nil {
		return err
	}
	return f.revalidate(ctx)
}

// Retain the original native while it is still at the authenticated flock
// stop. The generic process duplicator deliberately accepts only running or
// sleeping processes, so it remains appropriate for the supervisor only.
func (f *apkRemovalFirstHookKeeper) retainOriginalHandles(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if f == nil || f.owner != f || c == nil || f.consumers != c || c.firstHook != f || !c.original() || f.consumed || f.failed || f.nativeHandle != nil || f.supervisorHandle != nil {
		return errors.New("APK first-hook handle transfer lacks its unused original owners")
	}
	var err error
	f.nativeHandle, err = c.kept.duplicateStoppedNativeHandle(ctx)
	if err != nil {
		return err
	}
	f.supervisorHandle, err = duplicateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor)
	return err
}

func (f *apkRemovalFirstHookKeeper) publish(ctx context.Context) (result error) {
	// These are original descriptors created by this attempt, including partial
	// construction. Capture their final physical metadata before cleanup starts.
	defer func() {
		for _, pair := range []struct {
			file     *os.File
			identity *apkTransitionIdentity
		}{{f.gate, &f.gateIdentity}, {f.bindingFile, &f.bindingIdentity}} {
			if pair.file != nil {
				info, err := pair.file.Stat()
				if err != nil {
					result = errors.Join(result, err)
				} else {
					*pair.identity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
				}
			}
		}
	}()

	c := f.consumers
	p := c.preparation
	before, err := captureAPKNativeHooksWithNamedGate(ctx, "/", nil, nil, apkRemovalGateName)
	if err != nil || !reflect.DeepEqual(before, &p.scope.FirstHook.Hooks) {
		return errors.Join(errors.New("APK first-hook original hook inventory changed before publication"), err)
	}
	parent, err := openExistingPinnedServiceDirectory("/run")
	if err != nil {
		return err
	}
	f.runtimeParent = parent
	if err := attestRetainedDirectoryParent("/run", parent, false); err != nil {
		return err
	}
	if err := parent.root.Mkdir(filepath.Base(apkRemovalFirstHookRoot), 0700); err != nil {
		return errors.Join(errors.New("APK first-hook runtime namespace already exists or cannot be exclusively created"), err)
	}
	f.rootCreated = true
	if err := parent.file.Sync(); err != nil {
		return err
	}
	f.directory, err = openExistingPinnedServiceDirectory(apkRemovalFirstHookRoot)
	if err != nil {
		return err
	}
	f.listener, err = net.ListenUnix("unixpacket", &net.UnixAddr{Name: f.intent.SocketPath, Net: "unixpacket"})
	if err != nil {
		return err
	}
	f.listener.SetUnlinkOnClose(false)
	socketBefore, err := f.directory.root.Lstat("hook.sock")
	if err != nil {
		return err
	}
	f.socketIdentity = apkTransitionStat(socketBefore.Sys().(*syscall.Stat_t))
	if err := f.directory.root.Chmod("hook.sock", 0600); err != nil {
		return err
	}
	socketInfo, err := f.directory.root.Lstat("hook.sock")
	if err != nil {
		return err
	}
	f.socketIdentity = apkTransitionStat(socketInfo.Sys().(*syscall.Stat_t))
	f.gateDirectory, err = openExistingPinnedServiceDirectory("/" + apkTransitionGateDirectory)
	if err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent("/"+apkTransitionGateDirectory, f.gateDirectory, false); err != nil {
		return err
	}
	file, err := f.gateDirectory.root.OpenFile(apkRemovalGateName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	// Preserve a created name on every partial failure. Only exact same-owner
	// cleanup after original-family reaping may remove it.
	f.gate = file
	f.gateCreated = true
	if _, err := file.Write(f.intent.GateContent); err != nil {
		return err
	}
	if err := errors.Join(file.Chmod(0755), file.Sync(), f.gateDirectory.file.Sync()); err != nil { // #nosec G302 -- [0755] Finalize the APK removal hook as a readable, executable script with owner-only writes.
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	f.gate = nil
	f.gate, err = f.gateDirectory.root.OpenFile(apkRemovalGateName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer root.Close()
	gate, err := readAPKNativeHook(root, f.intent.GatePath)
	if err != nil {
		return err
	}
	hooks, err := captureAPKRemovalHooks(ctx, "/", &gate)
	if err != nil {
		return err
	}
	if err := validateAPKRemovalFirstHookInsertion(p.scope.FirstHook.Hooks, *hooks, gate); err != nil {
		return err
	}
	runtimeDigest, err := apkRemovalRuntimeBindingsDigest(c.launch.inputs)
	if err != nil {
		return err
	}
	plan := apkRemovalBarrierPlan{Original: c.kept.original.binding, SnapshotSHA256: c.kept.original.digest, Supervisor: c.launch.supervisor, Native: c.kept.offer.Native, Helper: c.launch.sourceIdentity, Lock: c.kept.offer.Lock, Gate: gate, Hooks: *hooks, Warnings: []string{}, RuntimeSHA256: runtimeDigest, StartupSHA256: c.launch.startup.proof.InputsSHA256, Repositories: &c.kept.offer.Repositories}
	digest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		return err
	}
	intentRaw, err := apkExecutionJSON(f.intent)
	if err != nil {
		return err
	}
	f.binding = apkRemovalFirstHookBinding{Schema: apkRemovalFirstHookBindingSchema, Intent: f.intent, IntentSHA256: apkTransitionDigest(intentRaw), Plan: plan, PlanSHA256: digest}
	if err := validateAPKRemovalFirstHookBinding(f.binding); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(f.binding)
	if err != nil {
		return err
	}
	f.bindingFile, err = f.directory.root.OpenFile("binding.json", os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.bindingFile.Write(raw); err != nil {
		return err
	}
	if err := errors.Join(f.bindingFile.Chmod(0400), f.bindingFile.Sync(), f.directory.file.Sync()); err != nil {
		return err
	}
	return f.checkPublication(ctx)
}

func (f *apkRemovalFirstHookKeeper) checkPublication(ctx context.Context) error {
	if f == nil || f.owner != f || f.directory == nil || f.gateDirectory == nil || f.gate == nil || f.bindingFile == nil {
		return errors.New("APK first-hook publication lacks original descriptors")
	}
	value, raw, err := readAPKRemovalFirstHookBinding(ctx)
	expected, encodeErr := apkExecutionJSON(f.binding)
	if err != nil || encodeErr != nil || !bytes.Equal(raw, expected) || !reflect.DeepEqual(value, f.binding) {
		return errors.Join(errors.New("APK first-hook published binding changed"), err, encodeErr)
	}
	original, err := f.bindingFile.Stat()
	named, namedErr := f.directory.root.Lstat("binding.json")
	if err != nil || namedErr != nil || !os.SameFile(original, named) {
		return errors.Join(errors.New("APK first-hook binding inode changed"), err, namedErr)
	}
	gate, err := f.gate.Stat()
	named, namedErr = f.gateDirectory.root.Lstat(apkRemovalGateName)
	if err != nil || namedErr != nil || !os.SameFile(gate, named) || apkTransitionStat(gate.Sys().(*syscall.Stat_t)) != f.binding.Plan.Gate.Identity {
		return errors.Join(errors.New("APK first-hook original gate changed"), err, namedErr)
	}
	socket, err := f.directory.root.Lstat("hook.sock")
	if err != nil || apkTransitionStat(socket.Sys().(*syscall.Stat_t)) != f.socketIdentity {
		return errors.Join(errors.New("APK first-hook original socket changed"), err)
	}
	hooks, err := captureAPKRemovalHooks(ctx, "/", &f.binding.Plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &f.binding.Plan.Hooks) {
		return errors.Join(errors.New("APK first-hook current hook inventory changed"), err)
	}
	return ctx.Err()
}

func (f *apkRemovalFirstHookKeeper) validateHeldData() error {
	if f.held == nil || f.held.Schema != apkRemovalFirstHookHeldSchema || !reflect.DeepEqual(f.held.Binding, f.binding) {
		return errors.New("APK first-hook held evidence differs from original publication")
	}
	raw, err := apkExecutionJSON(f.binding)
	if err != nil {
		return err
	}
	h := f.held
	o := h.Observation
	p := f.binding.Plan
	if p.Repositories == nil || !p.Repositories.valid() || o.Repositories == nil || *o.Repositories != *p.Repositories {
		return errors.New("APK first-hook held repositories differ from the original plan")
	}
	if h.HandoffSHA256 != apkTransitionDigest(raw) || o.PlanSHA256 != f.binding.PlanSHA256 || o.Peer.Supervisor != p.Supervisor || o.Peer.Native != p.Native || o.Peer.Helper.ParentPID != p.Native.PID || o.Peer.Helper.Executable != p.Helper || o.Peer.Request != (apkNativeHookPacket{Schema: apkRemovalHookObservationSchema, PlanSHA256: f.binding.PlanSHA256, HandoffSHA256: h.HandoffSHA256, Phase: "pre-commit", Status: "request"}) || o.State.Native != p.Native || o.State.Supervisor != p.Supervisor || o.State.Lock != p.Lock.Lock || o.Output.Native != p.Native || o.Output.SHA256 != o.Summary.OutputSHA256 {
		return errors.New("APK first-hook actual held generation is detached")
	}
	return nil
}

func (f *apkRemovalFirstHookKeeper) revalidate(ctx context.Context) error {
	if f == nil || f.owner != f || !f.consumed || !f.ready || f.failed || f.cleaned || f.consumers == nil || f.consumers.firstHook != f {
		return errors.New("APK first-hook live owner is absent, partial or refused")
	}
	c := f.consumers
	k := c.kept
	if !c.original() || !k.advanced || k.closed || k.failed {
		return errors.New("APK first-hook lost its original same-OFD keeper generation")
	}
	if err := c.launch.revalidateNativeLockPeer(ctx); err != nil {
		return err
	}
	if err := f.validateHeldData(); err != nil {
		return err
	}
	for _, pair := range []struct {
		file    *os.File
		process apkNativeProcess
	}{{f.nativeHandle, k.offer.Native}, {f.supervisorHandle, c.launch.supervisor}, {f.helperHandle, f.held.Observation.Peer.Helper}} {
		if err := validateAPKRemovalProcessHandle(ctx, pair.file, pair.process); err != nil {
			return err
		}
	}
	if f.binding.Plan.Repositories == nil || *f.binding.Plan.Repositories != k.offer.Repositories {
		return errors.New("APK first-hook live repositories differ from the original keeper offer")
	}
	if err := checkAPKRemovalProcessRepositories(ctx, k.offer.Native.PID, int(f.nativeHandle.Fd()), k.offer.Repositories); err != nil {
		return err
	}
	held, err := k.lock.Observe(ctx, false)
	if err != nil || held.Exited || held.Original != k.lock.proof {
		return errors.Join(errors.New("APK first-hook lost the original retained native OFD"), err)
	}
	if err := k.original.revalidate(ctx, k); err != nil {
		return err
	}
	if err := f.checkPublication(ctx); err != nil {
		return err
	}
	if err := checkAPKRemovalProcessRepositories(ctx, k.offer.Native.PID, int(f.nativeHandle.Fd()), k.offer.Repositories); err != nil {
		return err
	}
	return c.launch.revalidateNativeLockPeer(ctx)
}

func (c *apkRemovalConsumerCustody) revalidateNativePreparation(ctx context.Context) error {
	if c.firstHook != nil && c.firstHook.consumed {
		return c.firstHook.revalidate(ctx)
	}
	return c.kept.Revalidate(ctx)
}

// Catalog publication proves restoration only. Gate and protocol debt remains
// until these same original roles have reaped and exact owned names close.
func (f *apkRemovalFirstHookKeeper) closeAfterReaping(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if f == nil {
		return nil
	}
	if f.owner != f || c == nil || f.consumers != c || c.firstHook != f || c.preparation == nil || c.preparation.journal == nil || c.preparation.scope.Purpose != apkRemovalFirstHookPurpose {
		return errors.New("APK first-hook cleanup lost original phase and journal custody")
	}
	if f.cleaned {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("APK first-hook cleanup requires live bounded custody")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("APK first-hook cleanup requires a finite deadline")
	}
	c.launch.state.mu.Lock()
	reaped := c.launch.state.abortAttempted && c.launch.state.childrenReaped && c.launch.state.closed
	c.launch.state.mu.Unlock()
	if !reaped {
		return errors.New("APK first-hook cleanup precedes actual original family reaping")
	}
	handles := []*os.File{f.nativeHandle, f.supervisorHandle}
	if f.ready {
		handles = append(handles, f.helperHandle)
	}
	for _, handle := range handles {
		if handle != nil {
			dead, err := apkRemovalOriginalProcessReaped(ctx, handle)
			if err != nil || !dead {
				return errors.Join(errors.New("APK first-hook cleanup retains an unreaped original handle"), err)
			}
		}
	}
	if err := f.closeOwnedNames(ctx); err != nil {
		return errors.Join(errors.New("APK first-hook retains unresolved owned namespace and original lock custody"), err)
	}
	if err := f.checkRemovedNames(); err != nil {
		return err
	}
	if !f.referencesClosed {
		var result error
		if f.listener != nil {
			result = errors.Join(result, f.listener.Close())
			f.listener = nil
		}
		for _, file := range []*os.File{f.gate, f.bindingFile, f.nativeHandle, f.supervisorHandle, f.helperHandle, f.lockReference} {
			if file != nil {
				result = errors.Join(result, file.Close())
			}
		}
		for _, directory := range []*pinnedServiceDirectory{f.directory, f.gateDirectory, f.runtimeParent} {
			if directory != nil {
				result = errors.Join(result, directory.file.Close(), directory.root.Close())
			}
		}
		f.referencesClosed = true
		f.cleaned = true
		if result != nil {
			f.failed = true
			return result
		}
	}
	f.cleaned = true
	return nil
}

// This is original-owner cleanup progress, not a saved recovery protocol.
// Each marker records a successful descriptor-relative unlink. A later sync
// failure retries only the remaining original names and never adopts absence.
func (f *apkRemovalFirstHookKeeper) closeOwnedNames(ctx context.Context) (result error) {
	if f == nil || f.owner != f || ctx == nil || ctx.Err() != nil {
		return errors.New("APK first-hook namespace cleanup lacks original live owner")
	}
	if f.cleanupConflict {
		return errAPKFirstHookCleanupConflict
	}
	// A confirmed identity conflict ends this owner's cleanup authority. Timestamps
	// need not advance when a name changes twice within one filesystem clock tick.
	defer func() {
		if errors.Is(result, errAPKFirstHookCleanupConflict) {
			f.cleanupConflict = true
		}
	}()
	if f.rootRemoved {
		if err := f.checkRemovedNames(); err != nil {
			return err
		}
		if f.runtimeParent == nil {
			return errors.New("APK first-hook cleanup lost original runtime parent")
		}
		return f.runtimeParent.file.Sync()
	}
	if f.rootCreated && f.directory == nil || f.gateCreated && f.gate == nil {
		return errors.New("APK first-hook preserves partially created names without retained descriptors")
	}
	if f.directory == nil && f.gateDirectory == nil {
		return nil
	}
	for _, d := range []*pinnedServiceDirectory{f.directory, f.gateDirectory} {
		if d != nil {
			if err := attestRetainedDirectoryParent(d.root.Name(), d, false); err != nil {
				return err
			}
		}
	}
	if f.directory != nil {
		expected := map[string]bool{}
		if f.socketIdentity.Inode != 0 && !f.socketRemoved {
			expected["hook.sock"] = true
		}
		if f.bindingFile != nil && !f.bindingRemoved {
			expected["binding.json"] = true
		}
		if err := apkRemovalProducerDirectoryNames(f.directory, expected); err != nil {
			return err
		}
		if !f.socketRemoved && f.socketIdentity.Inode != 0 {
			named, err := f.directory.root.Lstat("hook.sock")
			if err != nil {
				return err
			}
			if apkTransitionStat(named.Sys().(*syscall.Stat_t)) != f.socketIdentity {
				return errors.Join(errAPKFirstHookCleanupConflict, errors.New("APK first-hook preserves a changed original socket"))
			}
			if f.listener != nil {
				if err := f.listener.Close(); err != nil {
					return err
				}
				f.listener = nil
			}
			if err := f.directory.root.Remove("hook.sock"); err != nil {
				return err
			}
			f.socketRemoved = true
		}
		if !f.bindingRemoved && f.bindingFile != nil {
			if err := apkRemovalFirstHookRemoveOriginal(f.directory, "binding.json", f.bindingFile, f.bindingIdentity); err != nil {
				return err
			}
			f.bindingRemoved = true
		}
		if err := f.directory.file.Sync(); err != nil {
			return err
		}
	}
	if !f.gateRemoved && f.gate != nil {
		if f.gateDirectory == nil {
			return errors.New("APK first-hook original gate parent is absent")
		}
		if err := apkRemovalFirstHookRemoveOriginal(f.gateDirectory, apkRemovalGateName, f.gate, f.gateIdentity); err != nil {
			return err
		}
		f.gateRemoved = true
	}
	if f.gateDirectory != nil {
		if err := f.gateDirectory.file.Sync(); err != nil {
			return err
		}
	}
	if f.directory != nil {
		parent := f.runtimeParent
		if parent == nil || parent.root.Name() != filepath.Dir(f.directory.root.Name()) {
			return errors.New("APK first-hook cleanup lost original runtime ancestry")
		}
		named, err := parent.root.Lstat(filepath.Base(f.directory.root.Name()))
		held, heldErr := f.directory.file.Stat()
		if err != nil || heldErr != nil {
			return errors.Join(err, heldErr)
		}
		if !os.SameFile(named, held) {
			return errors.Join(errAPKFirstHookCleanupConflict, errors.New("APK first-hook preserves a substituted cleanup namespace"))
		}
		if err := parent.root.Remove(filepath.Base(f.directory.root.Name())); err != nil {
			return err
		}
		f.rootRemoved = true
		if err := parent.file.Sync(); err != nil {
			return err
		}
	}
	return nil
}
func apkRemovalFirstHookRemoveOriginal(parent *pinnedServiceDirectory, name string, file *os.File, identity apkTransitionIdentity) error {
	if parent == nil || file == nil || identity.Inode == 0 {
		return errors.New("APK first-hook cleanup lacks the originally created object")
	}
	named, err := parent.root.Lstat(name)
	held, heldErr := file.Stat()
	if err != nil || heldErr != nil {
		return errors.Join(err, heldErr)
	}
	if !os.SameFile(named, held) || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != identity || apkTransitionStat(held.Sys().(*syscall.Stat_t)) != identity {
		return errAPKFirstHookCleanupConflict
	}
	return parent.root.Remove(name)
}

// Reaping and exact gate cleanup allow references to close, but do not settle
// an incomplete image journal. Its unchanged durable active state remains debt.
func (p *apkRemovalExecutionPreparation) closeFirstHookDebtAfterReaping(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if !p.originalAbsent(c) || p.scope.Purpose != apkRemovalFirstHookPurpose || c.firstHook == nil || c.firstHook.owner != c.firstHook || c.firstHook.consumers != c || !c.firstHook.cleaned || p.journal == nil || p.journal.owner != p.journal || p.journal.consumers != c || ctx == nil || ctx.Err() != nil {
		return errors.New("APK first-hook debt closure lacks its original reaped and cleaned generation")
	}
	c.launch.state.mu.Lock()
	reaped := c.launch.state.abortAttempted && c.launch.state.childrenReaped && c.launch.state.closed
	c.launch.state.mu.Unlock()
	if !reaped {
		return errors.New("APK first-hook debt closure precedes original family reaping")
	}
	j := p.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	var closeErr error
	if j.pending != nil && j.pending.response != nil {
		closeErr = errors.Join(closeErr, j.pending.response.Close())
		j.pending.response = nil
	}
	if j.retirement != nil && j.retirement.response != nil {
		closeErr = errors.Join(closeErr, j.retirement.response.Close())
		j.retirement.response = nil
	}
	j.closed = true
	j.failed = true
	for _, image := range p.images {
		if image != nil {
			closeErr = errors.Join(closeErr, image.close())
		}
	}
	p.failed = true
	p.closed = true
	p.result = errors.Join(p.result, errors.New("APK first-hook operation failed; unchanged durable preparation and any image-mode debt remain retained"), closeErr)
	return p.result
}

// Successful unlink markers never authorize deleting a replacement. Fresh
// absence checks detect recreation before the last original OFD can close.
func (f *apkRemovalFirstHookKeeper) checkRemovedNames() error {
	for _, entry := range []struct {
		removed bool
		parent  *pinnedServiceDirectory
		name    string
	}{{f.gateRemoved, f.gateDirectory, apkRemovalGateName}, {f.rootRemoved, f.runtimeParent, filepath.Base(apkRemovalFirstHookRoot)}} {
		if !entry.removed {
			continue
		}
		if entry.parent == nil {
			return errors.New("APK first-hook removed name lost original parent")
		}
		if err := attestRetainedDirectoryParent(entry.parent.root.Name(), entry.parent, false); err != nil {
			return err
		}
		name := entry.name
		if entry.parent == f.runtimeParent && f.directory != nil {
			name = filepath.Base(f.directory.root.Name())
		}
		if _, err := entry.parent.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK first-hook preserves a recreated cleanup name"), err)
		}
	}
	if !f.rootRemoved && f.directory != nil {
		if err := attestRetainedDirectoryParent(f.directory.root.Name(), f.directory, false); err != nil {
			return err
		}
		for _, entry := range []struct {
			removed bool
			name    string
		}{{f.socketRemoved, "hook.sock"}, {f.bindingRemoved, "binding.json"}} {
			if entry.removed {
				if _, err := f.directory.root.Lstat(entry.name); !errors.Is(err, os.ErrNotExist) {
					return errors.Join(errors.New("APK first-hook preserves a recreated runtime name"), err)
				}
			}
		}
	}
	return nil
}
