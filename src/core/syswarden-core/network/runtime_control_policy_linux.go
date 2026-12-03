//go:build linux

package network

import (
	"encoding/hex"
	"encoding/json"
	"net"
)

func runtimePolicyDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	raw, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(raw) == value
}

func (server *RuntimeControlServer) handleLoadedPolicy(connection *net.UnixConn, request runtimeControlRequest) {
	if request.Entry != "" || !runtimePolicyDigest(request.Challenge) {
		return
	}
	response := runtimeControlResponse{Version: 2, Challenge: request.Challenge}
	if !server.initialized.Load() || server.loadedPolicy == nil {
		response.Error = "runtime initialization is incomplete"
	} else {
		policy, err := server.loadedPolicy()
		if err != nil || policy.Schema != "syswarden-core-loaded-policy-v2" ||
			!runtimePolicyDigest(policy.ApprovalSHA256) || !runtimePolicyDigest(policy.PolicySHA256) ||
			!runtimePolicyDigest(policy.CoreExecutableSHA256) || !runtimePolicyDigest(policy.HostSHA256) || !runtimePolicyDigest(policy.SettingsSHA256) {
			response.Error = "loaded runtime policy is unavailable"
		} else if !server.initialized.Load() {
			response.Error = "runtime is stopping"
		} else {
			response.OK = true
			response.LoadedPolicy = &policy
		}
	}
	_ = json.NewEncoder(connection).Encode(response)
}
