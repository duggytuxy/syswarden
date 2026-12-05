//go:build linux

package network

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"syswarden-core/config"
)

func TestRuntimeControlLoadedPolicyRequiresInitializationAndEchoesChallenge(t *testing.T) {
	manager, _ := lifecycleManagerFixture(t)
	path := filepath.Join(runtimeControlTestDirectory(t), "policy.sock")
	policy := config.LoadedActivation{CoreExecutableSHA256: strings.Repeat("e", 64), Schema: "syswarden-core-loaded-policy-v2", ApprovalSHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64), HostSHA256: strings.Repeat("c", 64), SettingsSHA256: strings.Repeat("d", 64)}
	var unavailable atomic.Bool
	server, err := startRuntimeControlServerWithPolicy(path, os.Geteuid(), manager, func() (config.LoadedActivation, error) {
		if unavailable.Load() {
			return config.LoadedActivation{}, errors.New("private diagnostic")
		}
		return policy, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	challenge := strings.Repeat("e", 64)
	request := `{"version":2,"action":"loaded-policy","challenge":"` + challenge + `"}`
	query := func() runtimeControlResponse {
		t.Helper()
		var result runtimeControlResponse
		if err := json.Unmarshal(callRuntimeControlFixture(t, path, request), &result); err != nil {
			t.Fatal(err)
		}
		if result.Version != 2 || result.Challenge != challenge {
			t.Fatal("missing live challenge", result)
		}
		return result
	}
	if result := query(); result.OK || result.LoadedPolicy != nil {
		t.Fatal("receipt before initialization", result)
	}
	server.MarkInitialized()
	result := query()
	if !result.OK || result.LoadedPolicy == nil || *result.LoadedPolicy != policy {
		t.Fatal("loaded policy lost", result)
	}
	// Each reply uses its caller's unpredictable challenge, not a disk receipt.
	challenge = strings.Repeat("f", 64)
	request = `{"version":2,"action":"loaded-policy","challenge":"` + challenge + `"}`
	if result := query(); !result.OK {
		t.Fatal(result)
	}
	unavailable.Store(true)
	if result := query(); result.OK || result.LoadedPolicy != nil || strings.Contains(result.Error, "private") {
		t.Fatal("unavailable policy became acceptance or disclosed diagnostics", result)
	}
	model, pending, err := manager.store.load()
	if err != nil || pending != nil || model.Sequence != 1 {
		t.Fatal("read-only query mutated lifecycle", model, err)
	}
}

func TestRuntimeControlLoadedPolicyRejectsCrossVersionAndMalformedRequests(t *testing.T) {
	manager, _ := lifecycleManagerFixture(t)
	path := filepath.Join(runtimeControlTestDirectory(t), "policy.sock")
	server, err := startRuntimeControlServerAt(path, os.Geteuid(), manager)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	for name, request := range map[string]string{
		"missing-challenge":   `{"version":2,"action":"loaded-policy"}`,
		"short-challenge":     `{"version":2,"action":"loaded-policy","challenge":"abc"}`,
		"uppercase-challenge": `{"version":2,"action":"loaded-policy","challenge":"` + strings.Repeat("A", 64) + `"}`,
		"entry":               `{"version":2,"action":"loaded-policy","entry":"192.0.2.60","challenge":"` + strings.Repeat("a", 64) + `"}`,
		"v1-with-challenge":   `{"version":1,"action":"unban","entry":"192.0.2.60","challenge":"` + strings.Repeat("a", 64) + `"}`,
		"v2-mutation":         `{"version":2,"action":"unban","entry":"192.0.2.60"}`,
		"duplicate":           `{"version":2,"action":"loaded-policy","challenge":"` + strings.Repeat("a", 64) + `","challenge":"` + strings.Repeat("b", 64) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if wire := callRuntimeControlFixture(t, path, request); len(wire) != 0 {
				t.Fatal("malformed query received evidence", string(wire))
			}
		})
	}
}
