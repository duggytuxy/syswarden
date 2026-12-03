//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
)

func isolatedSSHVMNativeUpdateReview(t *testing.T, wire []byte, label string) string {
	t.Helper()
	prefix := label + " SHA-256: "
	at := bytes.Index(wire, []byte(prefix))
	if at < 1 || bytes.Count(wire, []byte(prefix)) != 1 {
		t.Fatal("native update omitted its separate review digest", string(wire))
	}
	record := wire[:at]
	digest := strings.SplitN(string(wire[at+len(prefix):]), "\n", 2)[0]
	if !json.Valid(record) || !lowerDigest.MatchString(digest) || digestBytes(record) != digest {
		t.Fatal("native update review differs from its exact retained bytes")
	}
	return digest
}

// The source SYSwarden core is inactive, while independently accepted managed
// SSH is live. A payload update must preserve both classifications and may not
// manufacture candidate runtime activation from historical SSH acceptance.
func isolatedSSHVMUpdateAcceptedManagedPolicy(t *testing.T, ctx context.Context, backend net.Listener, name string) {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	if name != "syswarden" && name != "syswarden-base" {
		t.Fatal("managed native update requires an exact DEB identity")
	}
	if os.Getenv("SYSWARDEN_SSH_VM_NATIVE_EXPECTED_VERSION") != "5.00.0" {
		t.Fatal("native update did not start from its selected source version")
	}
	managed := recoveryImage(isolatedSSHMainImage(t))
	history := isolatedSSHRecoveryHistory(t, ctx)
	administrator := isolatedSSHVMAdminSnapshot(t, ctx, "before-managed-native-update")
	listeners, err := isolatedSSHVMObserveListeners(ctx)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"update", "native", "prepare", "--mode", "inactive", "--source-bundle", "/root/lab/source-bundle", "--source-version", "v5.00.0", "--candidate-bundle", "/root/lab/candidate-bundle", "--candidate-version", "v5.00.1"}
	wire, err := isolatedSSHVMNativeCommand(t, ctx, "managed-native-update-prepare", "/opt/syswarden/bin/syswarden-cli", args...)
	if err != nil {
		t.Fatal("accepted SSH blocked or was changed by native preparation", err, string(wire))
	}
	preparation := isolatedSSHVMNativeUpdateReview(t, wire, "Preparation")
	wire, err = isolatedSSHVMNativeCommand(t, ctx, "managed-native-update-review", "/opt/syswarden/bin/syswarden-cli", "update", "native", "review", preparation)
	if err != nil {
		t.Fatal("accepted SSH native update review", err, string(wire))
	}
	execution := isolatedSSHVMNativeUpdateReview(t, wire, "Execution")
	if preparation == execution {
		t.Fatal("native update omitted separate execution review")
	}
	wire, err = isolatedSSHVMNativeCommand(t, ctx, "managed-native-update-apply", "/opt/syswarden/bin/syswarden-cli", "update", "native", "apply", execution)
	if err != nil {
		t.Fatal("accepted SSH native payload update", err, string(wire))
	}
	t.Setenv("SYSWARDEN_SSH_VM_NATIVE_EXPECTED_VERSION", "5.00.1")
	isolatedSSHVMRequireInstalledRegistration(t, ctx, "after-managed-native-update-registration", name, nil)
	installed, err := os.ReadFile("/opt/syswarden/bin/syswarden-cli")
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := os.ReadFile("/oracle/syswarden-cli")
	if err != nil || !bytes.Equal(installed, candidate) {
		t.Fatal("native update did not install the exact captured candidate CLI", err)
	}
	if !reflect.DeepEqual(managed, recoveryImage(isolatedSSHMainImage(t))) || !reflect.DeepEqual(history, isolatedSSHRecoveryHistory(t, ctx)) || !reflect.DeepEqual(administrator, isolatedSSHVMAdminSnapshot(t, ctx, "after-managed-native-update")) {
		t.Fatal("native payload update changed accepted SSH images/history or administrator protection")
	}
	after, err := isolatedSSHVMObserveListeners(ctx)
	if err != nil || after.SocketsSHA256 != listeners.SocketsSHA256 || !reflect.DeepEqual(after.Process, listeners.Process) {
		t.Fatal("native payload update restarted or replaced the accepted SSH generation", err)
	}
	for _, unit := range []string{"syswarden-core.service", "syswarden-firewall.service"} {
		if _, err := isolatedSSHVMNativeCommand(t, ctx, "after-managed-update-inactive-"+strings.TrimSuffix(unit, ".service"), "/usr/bin/systemctl", "is-active", "--quiet", unit); err == nil {
			t.Fatal("native payload update activated the candidate runtime", unit)
		}
	}
	isolatedSSHForwardProbe(t, backend.Addr().String(), false)
	if _, err := InspectRemovalEvidence(ctx); err == nil {
		t.Fatal("native update erased active managed SSH removal ownership")
	}
	t.Log("actual source-bound DEB update preserved exact accepted managed SSH, original listener generation, fresh authenticated forwarding policy and administrator protection; candidate core activation remains pending")
}
