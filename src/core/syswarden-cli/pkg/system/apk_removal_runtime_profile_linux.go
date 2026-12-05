//go:build linux

package system

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
)

const apkRemovalRuntimeProfileID = "alpine-3.24-apk-3.0.8-r0-amd64-runtime-v1"

type apkRemovalRuntimeProfileObservation struct {
	Profile      string `json:"profile"`
	InputsSHA256 string `json:"inputs_sha256"`
}

// Bind the exact distribution runtime independently of caller-captured hashes
// or version output. These SHA256 values were matched to the signed Alpine
// x86_64 archives: apk-tools/libapk 3.0.8-r0, musl 1.2.6-r3, OpenSSL 3.5.9-r0
// and zlib 1.3.2-r1. The APK recipe at aports commit
// 4588b452722bd4800efdc6cce4f6e980e02a997f binds the reviewed upstream source
// and distribution patch. Historical signatures were independently verified;
// production matching below uses exact SHA256 bytes, not a legacy signer.
//
// This is a finite provenance profile, not whole-operation semantic admission.
// A different distribution or security update requires its own reviewed profile
// and lifecycle evidence; this function never requests or performs a downgrade.
func bindAPKRemovalRuntimeProfile(inputs []apkRemovalRuntimeBinding) (apkRemovalRuntimeProfileObservation, error) {
	var empty apkRemovalRuntimeProfileObservation
	digest, err := apkRemovalRuntimeBindingsDigest(inputs)
	if err != nil {
		return empty, err
	}
	expected := []struct {
		path   string
		size   int64
		sha256 string
	}{
		{"/lib/ld-musl-x86_64.so.1", 670312, "095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5"},
		{"/sbin/apk", 115096, "80ac076736f35434f0df4a041578ec8f760eb545a71424fd6b6e1403a8a65312"},
		{"/usr/lib/libapk.so.3.0.0", 277184, "12a612195b5c7918ff48fa2aa84753025be7167f57d055353a81d338d3f1ae13"},
		{"/usr/lib/libcrypto.so.3", 4993808, "bb2d86be6845456696f90f0948b6de6369f66612b7cf3ffa755e664436fdbc88"},
		{"/usr/lib/libssl.so.3", 843640, "ed8d30405217b3904a8df9ac311002d0ae43df516e60c5b3a8a998eda68ee340"},
		{"/usr/lib/libz.so.1.3.2", 108376, "ecc8b9dfc45eb7fa29b410ffaca6257873890de53b80fe91735737b49067c5f2"},
	}
	if len(inputs) != len(expected) {
		return empty, errors.New("APK removal runtime is outside the reviewed distribution profile")
	}
	for i, want := range expected {
		actual := inputs[i]
		if actual.Path != want.path || actual.File.Identity.Size != want.size || actual.File.SHA256 != want.sha256 {
			return empty, errors.New("APK removal runtime bytes differ from the reviewed distribution profile")
		}
	}
	return apkRemovalRuntimeProfileObservation{apkRemovalRuntimeProfileID, digest}, nil
}

type apkRemovalProfileBarrierObservation struct {
	Profile       apkRemovalRuntimeProfileObservation `json:"profile"`
	Runtime       apkRemovalRuntimeBarrierObservation `json:"runtime"`
	Lock          apkRemovalHeldLockObservation       `json:"lock"`
	StartupSHA256 string                              `json:"startup_sha256"`
}

// Compose independent distribution bytes, retained startup inputs and actual
// mapped-file observation with the authenticated first-hook barrier. The caller
// must also validate this same custody before native exec. This observer grants
// no acknowledgment, mutation exclusion, recovery or installed CLI authority.
func observeAPKRemovalProfileBarrier(ctx context.Context, host string, conn *net.UnixConn, snapshot, output *os.File, plan apkRemovalBarrierPlan, handoffSHA256 string, inputs []apkRemovalRuntimeBinding, startup *apkRemovalStartupCustody, lock *apkRemovalNativeLockCustody) (apkRemovalProfileBarrierObservation, error) {
	var empty apkRemovalProfileBarrierObservation
	profile, err := bindAPKRemovalRuntimeProfile(inputs)
	if err != nil {
		return empty, err
	}
	if startup == nil || startup.loader == nil || startup.loader.root != host || startup.proof.Profile != profile || plan.RuntimeSHA256 != profile.InputsSHA256 || !validSHA256(plan.StartupSHA256) || plan.StartupSHA256 != startup.proof.InputsSHA256 {
		return empty, errors.New("APK removal profile lacks the same held startup and peer bindings")
	}
	if lock == nil || lock.named == nil || lock.root != host || lock.proof.Native != plan.Native || !reflect.DeepEqual(lock.named.proposal, plan.Lock) {
		return empty, errors.New("APK removal profile lacks the same held native lock")
	}
	if _, err = lock.Observe(ctx, false); err != nil {
		return empty, err
	}
	if err = startup.Revalidate(ctx); err != nil {
		return empty, err
	}
	observation, err := observeAPKRemovalRuntimeBarrier(ctx, host, conn, snapshot, output, plan, handoffSHA256, inputs)
	if err != nil {
		return empty, err
	}
	if err = startup.Revalidate(ctx); err != nil {
		return empty, err
	}
	held, err := lock.Observe(ctx, false)
	if err != nil {
		return empty, err
	}
	return apkRemovalProfileBarrierObservation{Profile: profile, Runtime: observation, Lock: held, StartupSHA256: startup.proof.InputsSHA256}, nil
}
