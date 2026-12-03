//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

type apkRemovalFamilyNativeRequest struct {
	Native apkNativeProcess
	Reply  chan apkRemovalFamilyNativeReply
}

type apkRemovalFamilyNativeReply struct {
	Held *apkRemovalFamilyNativeHeld
	Err  error
}

// This original root handle comes from the still-running tracer's own ledger.
// It contains no native flock, confirmation grant or complete consumer fence.
type apkRemovalFamilyNativeHeld struct {
	family *apkRemovalFamilyController
	native apkNativeProcess
	handle *os.File
}

func (h *apkRemovalFamilyNativeHeld) Close() error {
	if h == nil || h.handle == nil {
		return nil
	}
	return h.handle.Close()
}

func (c *apkRemovalFamilyController) RetainNative(ctx context.Context, native apkNativeProcess) (*apkRemovalFamilyNativeHeld, error) {
	if c == nil || ctx == nil || c.nativeRequests == nil {
		return nil, errors.New("APK native retention lacks the original family controller")
	}
	request := apkRemovalFamilyNativeRequest{Native: native, Reply: make(chan apkRemovalFamilyNativeReply)}
	select {
	case c.nativeRequests <- request:
	case <-c.done:
		return nil, errors.Join(errors.New("APK native family is already closed"), c.final.Err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case reply := <-request.Reply:
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, reply.Held.Close())
		}
		return reply.Held, reply.Err
	case <-c.done:
		return nil, errors.Join(errors.New("APK native family ended before original handle retention"), c.final.Err)
	}
}

func retainAPKRemovalFamilyNative(ctx context.Context, family *apkRemovalFamilyController, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int, native apkNativeProcess) (_ *apkRemovalFamilyNativeHeld, result error) {
	if ctx == nil || family == nil || native.PID != record.Root || native.PID != family.PID || native.ParentPID != os.Getpid() || record.Options != 0x10005e || !record.BootstrapGateReleased || len(handles) != 1 || record.OriginalGroupStarts[native.PID] != native.Start {
		return nil, errors.New("APK pre-confirmation native role differs from the original traced root")
	}
	fd, ok := handles[native.PID]
	if !ok {
		return nil, errors.New("APK pre-confirmation native handle is absent")
	}
	actual, err := observeAPKNativeProcess(ctx, native.PID)
	if err != nil || actual != native {
		return nil, errors.Join(errors.New("APK pre-confirmation native executable changed"), err)
	}
	identity, err := readAPKRemovalFamilyTask(native.PID)
	if err != nil || identity.Start != native.Start || identity.TGID != native.PID || identity.Tracer != record.Tracer || identity.NoNewPrivs != 1 || identity.Seccomp != 2 || identity.Filters != 1 {
		return nil, errors.Join(errors.New("APK pre-confirmation native lost original inherited containment"), err)
	}
	entries, err := readAPKRemovalFamilyTasks(native.PID)
	if err != nil || len(entries) != 1 || len(tasks) != 1 || entries[0] != native.PID {
		return nil, errors.Join(errors.New("APK pre-confirmation native has unexpected threads or descendants"), err)
	}
	task := tasks[native.PID]
	if task == nil || !task.Announced || task.WaitingFor != 0 || task.Identity.Start != native.Start {
		return nil, errors.New("APK pre-confirmation native lacks its original traced birth")
	}
	copy, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	h := &apkRemovalFamilyNativeHeld{family: family, native: native, handle: os.NewFile(uintptr(copy), "apk-pre-confirmation-original-native")}
	if err := validateAPKRemovalProcessHandle(ctx, h.handle, native); err != nil {
		return nil, errors.Join(err, h.Close())
	}
	return h, nil
}
