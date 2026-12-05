//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
)

// NativeRepairHook has no standalone package authority. It reauthenticates the
// exact closed origin and accepts only the live original coordinator response.
func NativeRepairHook(ctx context.Context, digest, phase string) (result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if !validSHA256(digest) || phase != "pre-remove" && phase != "pre-install" && phase != "post-remove" && phase != "post-install" {
		return errors.New("native repair hook identity or phase is invalid")
	}
	bounded, stop := context.WithTimeout(ctx, apkNativeHookTimeout)
	defer stop()
	updateRoot, err := openNativeUpdateDirectory(nativeUpdateRoot)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(updateRoot)) }()
	directory, preparation, _, execution, err := loadNativeRepairExecution(bounded, updateRoot, digest)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(directory), closeAPKExecutionDirectory(preparation))
	}()
	if !slices.Contains(execution.phases(), phase) {
		return errors.New("native repair hook phase is absent from the authenticated package")
	}
	var armed nativeRepairArmed
	raw, err := nativeUpdateRead(directory, "armed.json", &armed)
	if err != nil {
		return err
	}
	if err := nativeRepairValidateAuthority(directory, digest, execution, armed, true); err != nil {
		return err
	}
	self, err := observeAPKNativeProcess(bounded, os.Getpid())
	if err != nil || self.Executable != armed.Helper {
		return errors.New("native repair hook is not the retained original helper")
	}
	verifyCoordinator := func() error {
		current, err := observeAPKNativeProcess(bounded, armed.Coordinator.PID)
		if err != nil {
			return err
		}
		return verifyNativeRepairCoordinatorAt(bounded, "/", execution, current, armed.Coordinator, phase)
	}
	if err := verifyCoordinator(); err != nil {
		return err
	}
	socket := fmt.Sprintf("/proc/self/fd/%d/%s", directory.fd, nativeRepairSocket)
	info, err := directory.root.Lstat(nativeRepairSocket)
	if err != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != armed.Socket {
		return errors.New("native repair hook socket changed")
	}
	dialer := net.Dialer{Timeout: apkNativeHookTimeout}
	connection, err := dialer.DialContext(bounded, "unixpacket", socket)
	if err != nil {
		return err
	}
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return errors.Join(errors.New("native repair hook requires credential transport"), connection.Close())
	}
	defer func() { result = errors.Join(result, conn.Close()) }()
	stopped := context.AfterFunc(bounded, func() { _ = conn.Close() })
	defer stopped()
	if err := configureAPKHookConnection(conn); err != nil {
		return err
	}
	packet := apkNativeHookPacket{nativeRepairHandoffSchema, digest, apkTransitionDigest(raw), phase, "request"}
	if err := writeAPKHookPacket(conn, packet); err != nil {
		return err
	}
	response, credentials, err := readAPKHookPacket(conn)
	if err != nil {
		return err
	}
	packet.Status = "continue"
	if response != packet || credentials.Uid != 0 || credentials.Gid != 0 || int(credentials.Pid) != armed.Coordinator.PID {
		return errors.New("native repair continuation lacks original coordinator credentials")
	}
	if err := verifyCoordinator(); err != nil {
		return err
	}
	return bounded.Err()
}

func nativeRepairAdmissionExecutionDigest(raw []byte) (string, error) {
	parts := strings.Split(string(raw), "/execution-")
	if len(parts) != 2 {
		return "", errors.New("native repair admission lacks an exact active gate")
	}
	digest, _, found := strings.Cut(parts[1], "/")
	expected, err := nativeRepairGate(digest)
	if !found || err != nil || string(expected) != string(raw) {
		return "", errors.New("native repair admission gate differs")
	}
	return digest, nil
}

func authorizeNativeRepairInstallAdmission(ctx context.Context, updateRoot *pinnedServiceDirectory, active apkTransitionHostEntry, digest string, native apkNativeProcess, arguments []string, source nativeDEBRegistration, name, archive string) (result error) {
	directory, preparation, plan, execution, err := loadNativeRepairExecution(ctx, updateRoot, digest)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(directory), closeAPKExecutionDirectory(preparation))
	}()
	actual := nativeRepairRegistration(source)
	if name != execution.Source.PackageName || actual != execution.Registration || native.Executable != execution.NativeManager {
		return errors.New("native repair admission differs from exact original archive and installed registration")
	}
	if err := nativeRepairReviewCurrent(plan, time.Now().UTC()); err != nil {
		return err
	}
	var armed nativeRepairArmed
	if _, err := nativeUpdateRead(directory, "armed.json", &armed); err != nil {
		return err
	}
	if !reflect.DeepEqual(armed.Dispatcher, active) || native.ParentPID != armed.Coordinator.PID {
		return errors.New("native repair admission is not the approved original package child")
	}
	if err := nativeRepairValidateAuthority(directory, digest, execution, armed, false); err != nil {
		return err
	}
	// The coordinator may still be publishing native-started.json while dpkg
	// enters pre-invoke. That record grants no pre-invoke authority: current
	// native executable, parent and coordinator are independently proved here.
	// All callbacks later require the complete canonical started witness.
	phases := execution.phases()
	if err := nativeRepairLiveInventory(directory, false, 0, phases); err != nil {
		if withStarted := nativeRepairLiveInventory(directory, true, 0, phases); withStarted != nil {
			return errors.Join(err, withStarted)
		}
	}
	coordinator, err := observeAPKNativeProcess(ctx, armed.Coordinator.PID)
	if err != nil || coordinator != armed.Coordinator {
		return errors.New("native repair admission coordinator changed")
	}
	if err := verifyNativeRepairAdmissionArchive(ctx, execution, armed, arguments, archive); err != nil {
		return err
	}
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || self.Executable != execution.Source.Tool.Executable {
		return errors.New("native repair admission helper is not the intact original installed CLI")
	}
	if err := nativeUpdateDescends(ctx, self, native); err != nil {
		return err
	}
	held, err := holdNativeRepairArchive(ctx, execution.Source)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, held.Close()) }()
	confirmed, err := observeAPKNativeProcess(ctx, armed.Coordinator.PID)
	if err != nil || confirmed != coordinator {
		return errors.New("native repair admission coordinator changed during archive authentication")
	}
	inputs, err := nativeObservationInputsForRepair(&execution.Source)
	if err != nil {
		return err
	}
	if err := attestNativeRepairDispatchInputs(ctx, inputs); err != nil {
		return err
	}
	gate, err := readAPKNativeHookMode(updateRoot.root, "active-hook", 0700)
	if err != nil || !reflect.DeepEqual(gate, active) {
		return errors.New("native repair admission dispatcher changed during authentication")
	}
	return ctx.Err()
}
