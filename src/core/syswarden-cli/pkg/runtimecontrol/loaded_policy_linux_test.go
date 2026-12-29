//go:build linux

package runtimecontrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func receiptFixture(t *testing.T, change func(map[string]any, string) []byte) (string, ExpectedPolicy) {
	t.Helper()
	directory, err := os.MkdirTemp("", "sw-receipt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	path := filepath.Join(directory, "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = listener.Close() })
	dir, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Chmod("control.sock", 0600); err != nil {
		t.Fatal(err)
	}
	_ = dir.Close()
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	expected := ExpectedPolicy{ApprovalSHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64), HostSHA256: strings.Repeat("c", 64), ExecutableSHA256: hex.EncodeToString(hash.Sum(nil))}
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		raw, err := io.ReadAll(io.LimitReader(conn, 2049))
		if err != nil {
			return
		}
		var req map[string]any
		if json.Unmarshal(raw, &req) != nil {
			return
		}
		reply := map[string]any{"version": 2, "ok": true, "challenge": req["challenge"], "loaded_policy": map[string]any{
			"schema": "syswarden-core-loaded-policy-v2", "core_executable_sha256": expected.ExecutableSHA256, "approval_sha256": expected.ApprovalSHA256, "policy_sha256": expected.PolicySHA256, "host_sha256": expected.HostSHA256, "settings_sha256": strings.Repeat("d", 64)}}
		if change != nil {
			_, _ = conn.Write(change(reply, directory))
			return
		}
		_ = json.NewEncoder(conn).Encode(reply)
	}()
	return path, expected
}

func TestLoadedPolicyBindsLivePeerExecutableGenerationAndConsumedPolicy(t *testing.T) {
	path, expected := receiptFixture(t, nil)
	got, err := observeLoadedPolicyAt(t.Context(), path, os.Geteuid(), expected)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != os.Getpid() || got.StartTicks == 0 || got.ExecutableSHA256 != expected.ExecutableSHA256 || got.ApprovalSHA256 != expected.ApprovalSHA256 || got.PolicySHA256 != expected.PolicySHA256 || got.HostSHA256 != expected.HostSHA256 || got.SettingsSHA256 != strings.Repeat("d", 64) {
		t.Fatal("unbound runtime receipt", got)
	}
}

func TestLoadedPolicyRejectsUnrelatedExecutableBeforeSendingQuery(t *testing.T) {
	path, expected := receiptFixture(t, nil)
	expected.ExecutableSHA256 = strings.Repeat("0", 64)
	if got, err := observeLoadedPolicyAt(t.Context(), path, os.Geteuid(), expected); err == nil || got != (Receipt{}) {
		t.Fatal("unrelated executable accepted", got, err)
	}
}

func TestLoadedPolicyRejectsMalformedOrReplayedEvidence(t *testing.T) {
	for _, kind := range []string{"wrong-challenge", "approval", "policy", "host", "settings", "schema", "uninitialized", "false-with-policy", "unknown", "duplicate", "trailing", "oversized", "missing-ok", "endpoint-replaced"} {
		t.Run(kind, func(t *testing.T) {
			path, expected := receiptFixture(t, func(reply map[string]any, dir string) []byte {
				policy := reply["loaded_policy"].(map[string]any)
				switch kind {
				case "wrong-challenge":
					reply["challenge"] = strings.Repeat("0", 64)
				case "approval", "policy", "host":
					policy[kind+"_sha256"] = strings.Repeat("e", 64)
				case "settings":
					policy["settings_sha256"] = "unknown"
				case "schema":
					policy["schema"] = "unqualified"
				case "uninitialized":
					reply["ok"] = false
					reply["error"] = "runtime initialization is incomplete"
					delete(reply, "loaded_policy")
				case "false-with-policy":
					reply["ok"] = false
				case "unknown":
					reply["accepted"] = true
				case "missing-ok":
					delete(reply, "ok")
				case "oversized":
					return []byte(strings.Repeat(" ", 4097))
				case "endpoint-replaced":
					r, err := os.OpenRoot(dir)
					if err != nil {
						return nil
					}
					defer r.Close()
					if r.Rename("control.sock", "old.sock") != nil {
						return nil
					}
					if r.WriteFile("control.sock", []byte("unrelated"), 0600) != nil {
						return nil
					}
				}
				raw, _ := json.Marshal(reply)
				if kind == "duplicate" {
					raw = append([]byte(`{"ok":false,`), raw[1:]...)
				}
				if kind == "trailing" {
					raw = append(raw, []byte(" {}")...)
				}
				return raw
			})
			if got, err := observeLoadedPolicyAt(t.Context(), path, os.Geteuid(), expected); err == nil || got != (Receipt{}) {
				t.Fatal("invalid evidence accepted", got, err)
			}
		})
	}
}

func TestLoadedPolicyRequiresCurrentContextAndPrivateEndpoint(t *testing.T) {
	path, expected := receiptFixture(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := observeLoadedPolicyAt(ctx, path, os.Geteuid(), expected); err == nil {
		t.Fatal("cancelled query accepted")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Chmod("control.sock", 0660); err != nil { // #nosec G302 -- [0660] Allow group access to the control socket to exercise the nonprivate endpoint refusal.
		t.Fatal(err)
	}
	if _, err := observeLoadedPolicyAt(t.Context(), path, os.Geteuid(), expected); err == nil {
		t.Fatal("non-private socket accepted")
	}
}
