//go:build linux

package system

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"
)

// The caller runs actual OpenRC start attempts in its separate disposable
// namespace. This helper holds only the native mutex, not a product migration.
func TestOpenRCWireGuardNativeMutexOracle(t *testing.T) {
	if os.Getenv("SYSWARDEN_WG_OPENRC_MUTEX_ORACLE") != "isolated-rootless-v1" {
		t.Skip("requires the disposable OpenRC native mutex laboratory")
	}
	if runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 {
		t.Fatal("native mutex oracle requires an AMD64 remapped-root child")
	}
	uid, err := os.ReadFile("/proc/self/uid_map")
	if err != nil || !apkOracleRemappedRoot(uid) {
		t.Fatal("initial or ambiguous UID namespace", err)
	}
	gid, err := os.ReadFile("/proc/self/gid_map")
	if err != nil || !apkOracleRemappedRoot(gid) {
		t.Fatal("initial or ambiguous GID namespace", err)
	}
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	marker, err := root.ReadFile(".wireguard-mutex-oracle-v1")
	if err != nil || string(marker) != "SYSWARDEN-ISOLATED-OPENRC-MUTEX-V1\n" {
		t.Fatal("private native mutex marker is absent", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	lease, err := acquireOpenRCWireGuardMutex(ctx, nativeOpenRCObserver{root: "/", uid: 0, gid: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile("lock-ready", []byte("ready\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := root.Lstat("lock-release"); err == nil {
			if err := lease.Revalidate(ctx); err != nil {
				t.Fatal(err)
			}
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("native mutex fixture did not release within its bound")
		}
	}
}
