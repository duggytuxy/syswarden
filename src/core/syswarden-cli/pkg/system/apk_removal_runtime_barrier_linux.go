//go:build linux

package system

import (
	"context"
	"errors"
	"net"
	"os"
)

type apkRemovalRuntimeBarrierObservation struct {
	Barrier apkRemovalBarrierObservation       `json:"barrier"`
	Runtime apkRemovalMappedRuntimeObservation `json:"runtime"`
}

// Join the mapped-file proof to the same authenticated barrier proposal. The
// runtime inventory digest participates in the peer's exact plan binding. A
// caller cannot attach an unrelated runtime report after receiving the peer.
//
// This remains a read-only observation: no acknowledgment is sent. It does not
// supply startup path custody, native semantic admission, continuous exclusion,
// descendant containment or durable recovery needed before an actual erase.
func observeAPKRemovalRuntimeBarrier(ctx context.Context, host string, conn *net.UnixConn, snapshot, output *os.File, plan apkRemovalBarrierPlan, handoffSHA256 string, inputs []apkRemovalRuntimeBinding) (apkRemovalRuntimeBarrierObservation, error) {
	var empty apkRemovalRuntimeBarrierObservation
	digest, err := apkRemovalRuntimeBindingsDigest(inputs)
	if err != nil || !validSHA256(plan.RuntimeSHA256) || digest != plan.RuntimeSHA256 {
		return empty, errors.Join(errors.New("APK barrier runtime differs from the peer-bound inventory"), err)
	}
	before, err := observeAPKRemovalMappedRuntime(ctx, plan.Native, inputs)
	if err != nil {
		return empty, err
	}
	barrier, err := observeAPKRemovalBarrier(ctx, host, conn, snapshot, output, plan, handoffSHA256)
	if err != nil {
		return empty, err
	}
	after, err := observeAPKRemovalMappedRuntime(ctx, plan.Native, inputs)
	if err != nil || after != before {
		return empty, errors.Join(errors.New("APK mapped runtime changed across the authenticated barrier observation"), err)
	}
	return apkRemovalRuntimeBarrierObservation{barrier, after}, nil
}
