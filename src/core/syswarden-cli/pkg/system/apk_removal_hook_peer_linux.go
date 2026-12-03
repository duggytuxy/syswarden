//go:build linux

package system

import (
	"context"
	"errors"
	"net"
	"os"
)

const apkRemovalHookObservationSchema = "syswarden-apk-removal-hook-observation/v1"

// The coordinator independently supplies both proposed authority digests and
// process/image bindings. This component does not validate the proposed plan,
// create an approval, release a hook, or make a request single-use.
type apkRemovalHookPeerBinding struct {
	PlanSHA256, HandoffSHA256 string
	Supervisor, Native        apkNativeProcess
	Helper                    nativeActivationRuntimeFile
}

type apkRemovalHookPeerObservation struct {
	Request    apkNativeHookPacket `json:"request"`
	Supervisor apkNativeProcess    `json:"supervisor"`
	Native     apkNativeProcess    `json:"native"`
	Helper     apkNativeProcess    `json:"helper"`
}

// Observe a real kernel-authenticated sender before the caller checks original
// state, native planning and durable removal authority. No acknowledgment is
// sent. On failure the operation owner must stop its exact unreaped native
// child before releasing a package hook; package hooks do not reliably veto APK.
func observeAPKRemovalHookPeer(ctx context.Context, conn *net.UnixConn, expected apkRemovalHookPeerBinding) (_ apkRemovalHookPeerObservation, result error) {
	var empty apkRemovalHookPeerObservation
	if ctx == nil || conn == nil || !validSHA256(expected.PlanSHA256) || !validSHA256(expected.HandoffSHA256) ||
		expected.Supervisor.PID <= 1 || expected.Supervisor.Start == 0 || expected.Native.PID <= 1 ||
		expected.Native.PID == expected.Supervisor.PID || expected.Native.ParentPID != expected.Supervisor.PID || expected.Native.Start == 0 ||
		!validSHA256(expected.Helper.SHA256) || !validSHA256(expected.Supervisor.Executable.SHA256) || !validSHA256(expected.Native.Executable.SHA256) {
		return empty, errors.New("APK removal hook observation requires complete independent bindings")
	}
	bounded, cancel := context.WithTimeout(ctx, apkNativeHookTimeout)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return empty, err
	}
	if err := configureAPKHookConnection(conn); err != nil {
		return empty, err
	}
	deadline, ok := bounded.Deadline()
	if !ok {
		return empty, errors.New("APK removal hook observation has no finite deadline")
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return empty, err
	}
	join := retainNativeHookCancellation(bounded, func() { _ = conn.Close() })
	defer join()
	packet, credentials, err := readAPKHookPacket(conn)
	if err != nil {
		return empty, errors.Join(err, bounded.Err())
	}
	if packet != (apkNativeHookPacket{Schema: apkRemovalHookObservationSchema, PlanSHA256: expected.PlanSHA256, HandoffSHA256: expected.HandoffSHA256, Phase: "pre-commit", Status: "request"}) ||
		credentials == nil || credentials.Pid <= 1 || int64(credentials.Uid) != int64(os.Geteuid()) || int64(credentials.Gid) != int64(os.Getegid()) {
		return empty, errors.New("APK removal hook sender or request differs from the bound proposal")
	}
	helper, err := observeAPKNativeProcess(bounded, int(credentials.Pid))
	if err != nil || helper.ParentPID != expected.Native.PID || helper.Executable != expected.Helper {
		return empty, errors.Join(errors.New("APK removal hook is not the retained native child helper"), err)
	}
	for _, process := range []apkNativeProcess{expected.Supervisor, expected.Native, helper} {
		current, err := observeAPKNativeProcess(bounded, process.PID)
		if err != nil || current != process {
			return empty, errors.Join(errors.New("APK removal hook process chain changed"), err)
		}
	}
	if err := bounded.Err(); err != nil {
		return empty, err
	}
	return apkRemovalHookPeerObservation{packet, expected.Supervisor, expected.Native, helper}, nil
}
