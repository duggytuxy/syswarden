//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"syscall"
)

const apkRemovalConfigurationSchema = "syswarden-apk-removal-configuration-reference/v1"

type apkRemovalConfigurationPacket struct {
	Schema        string                `json:"schema"`
	Operation     string                `json:"operation"`
	Challenge     string                `json:"challenge"`
	BootID        string                `json:"boot_id"`
	Outside       apkNativeProcess      `json:"outside"`
	Keeper        apkNativeProcess      `json:"keeper"`
	Directory     apkTransitionIdentity `json:"directory"`
	MountID       uint64                `json:"mount_id"`
	AbsenceSHA256 string                `json:"absence_sha256"`
}

type apkRemovalConfigurationRequest struct {
	owner     *apkRemovalConfigurationRequest
	bootstrap *apkRemovalKeeperEntryBootstrap
	packet    apkRemovalConfigurationPacket
	used      bool
}

type apkRemovalConfigurationTransfer struct {
	owner             *apkRemovalConfigurationTransfer
	consumers         *apkRemovalConsumerCustody
	bootstrap         *apkRemovalKeeperEntryBootstrap
	file              *os.File
	packet            apkRemovalConfigurationPacket
	delivered, closed bool
}

func validateAPKRemovalConfigurationPacket(p apkRemovalConfigurationPacket, operation string, outside, keeper apkNativeProcess, challenge, boot string) error {
	if p.Schema != apkRemovalConfigurationSchema || p.Operation != operation || p.Outside != outside || p.Keeper != keeper || p.Challenge != challenge || !validSHA256(challenge) || p.BootID != boot || !apkRemovalBootIDPattern.MatchString(boot) || outside.PID <= 1 || keeper.ParentPID != outside.PID || keeper.Executable != outside.Executable {
		return errors.New("APK configuration packet differs from original live roles")
	}
	switch operation {
	case "request":
		if p.Directory != (apkTransitionIdentity{}) || p.MountID != 0 || p.AbsenceSHA256 != "" {
			return errors.New("APK configuration request claims unexpected custody")
		}
	case "reference":
		if p.Directory.Mode&syscall.S_IFMT != syscall.S_IFDIR || p.Directory.Mode&0022 != 0 || p.Directory.UID != 0 || p.Directory.GID != 0 || p.Directory.Inode == 0 || p.MountID == 0 || !validSHA256(p.AbsenceSHA256) {
			return errors.New("APK configuration reference metadata is incomplete")
		}
	default:
		return errors.New("APK configuration packet operation is unsupported")
	}
	return nil
}

// nil,nil is only the exact existing original abort control. A caller must
// branch directly to real family cleanup, not read another request afterward.
func receiveAPKRemovalConfigurationRequest(ctx context.Context, b *apkRemovalKeeperEntryBootstrap) (*apkRemovalConfigurationRequest, error) {
	if b == nil || b.owner != b || b.closed || b.sourceOwner == nil {
		return nil, errors.New("APK configuration request lacks original keeper bootstrap")
	}
	if err := b.sourceOwner.check(ctx); err != nil {
		return nil, err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, b.socket, b.outside, b.outsideHandle, 0)
	if err != nil {
		return nil, err
	}
	defer received.Close()
	var p apkRemovalConfigurationPacket
	if err := decodeAPKTransitionJSON(received.raw, &p); err == nil {
		canonical, err := apkExecutionJSON(p)
		if err != nil || !bytes.Equal(canonical, received.raw) {
			return nil, errors.New("APK configuration request is not canonical")
		}
		if err := validateAPKRemovalConfigurationPacket(p, "request", b.outside, b.keeper, b.packet.Challenge, b.packet.BootID); err != nil {
			return nil, err
		}
		request := &apkRemovalConfigurationRequest{bootstrap: b, packet: p}
		request.owner = request
		return request, nil
	}
	var abort apkRemovalKeeperEntryControl
	if err := decodeAPKTransitionJSON(received.raw, &abort); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(abort)
	if err != nil || !bytes.Equal(canonical, received.raw) || abort.Operation != "abort" {
		return nil, errors.New("APK configuration wait accepts only original request or abort")
	}
	if err := validateAPKRemovalKeeperEntryControl(abort, b.outside, b.keeper, b.packet.Challenge); err != nil {
		return nil, err
	}
	return nil, nil
}

func (c *apkRemovalConsumerCustody) SendConfigurationReference(ctx context.Context, b *apkRemovalKeeperEntryBootstrap, request *apkRemovalConfigurationRequest) (result error) {
	if c == nil || b == nil || request == nil {
		return errors.New("APK configuration transfer requires actual original request and consumer owners")
	}
	if err := c.Revalidate(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.original() || c.failed || c.closed || c.configuration != nil || b.owner != b || b.closed || b.sourceOwner != c.source || b.keeper != c.launch.keeper || b.packet.BootID != c.source.boot || request.owner != request || request.bootstrap != b || request.used {
		return errors.New("APK configuration transfer is original-owner and one-shot only")
	}
	if err := validateAPKRemovalConfigurationPacket(request.packet, "request", b.outside, b.keeper, b.packet.Challenge, b.packet.BootID); err != nil {
		return err
	}
	request.used = true
	t := &apkRemovalConfigurationTransfer{consumers: c, bootstrap: b}
	t.owner = t
	c.configuration = t
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	if err := validateAPKRemovalProcessHandle(ctx, b.outsideHandle, b.outside); err != nil {
		return err
	}
	var err error
	t.file, err = c.publication.DuplicateRemovalReference(ctx)
	if err != nil {
		return err
	}
	info, err := t.file.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("APK original configuration descriptor metadata is unavailable")
	}
	t.packet = request.packet
	t.packet.Operation = "reference"
	t.packet.Directory = apkTransitionStat(st)
	t.packet.AbsenceSHA256 = c.absence.SHA256()
	t.packet.MountID, err = observeAPKRemovalConfigurationReference(ctx, t.file, t.packet.Directory, b.keeper.PID)
	if err != nil {
		return err
	}
	if err := validateAPKRemovalConfigurationPacket(t.packet, "reference", b.outside, b.keeper, b.packet.Challenge, b.packet.BootID); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(t.packet)
	if err != nil {
		return err
	}
	if err := c.absence.Revalidate(ctx); err != nil {
		return err
	}
	if err := c.kept.Revalidate(ctx); err != nil {
		return err
	}
	t.delivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, b.socket, raw, []*os.File{t.file})
	if err != nil {
		return err
	}
	return errors.Join(c.absence.Revalidate(ctx), validateAPKRemovalProcessHandle(ctx, b.outsideHandle, b.outside), c.kept.Revalidate(ctx))
}

// Called only inside original consumer closure after actual family reaping.
// This closes one reference, never LOCK_UN on the shared flock description.
func (t *apkRemovalConfigurationTransfer) closeAfterReaping(c *apkRemovalConsumerCustody) error {
	if t == nil {
		return nil
	}
	if t.owner != t || t.consumers != c || c == nil || c.configuration != t || !c.original() {
		return errors.New("copied APK configuration transfer cannot close original reference")
	}
	if t.closed {
		return nil
	}
	c.launch.state.mu.Lock()
	reaped := c.launch.state.closed && c.launch.state.childrenReaped
	c.launch.state.mu.Unlock()
	if !reaped {
		return errors.New("APK configuration transfer closure precedes original family reaping")
	}
	t.closed = true
	if t.file != nil {
		return t.file.Close()
	}
	return nil
}
