//go:build linux && amd64

package sshpolicy

import "golang.org/x/crypto/ssh"

// HybridControllerHop pairs one already authenticated controller client
// with an independently retained session digest and observed offers.
// The caller must establish the provenance and freshness of all inputs.
type HybridControllerHop struct {
	Client        *ssh.Client
	SessionSHA256 string
	ClientOffer   []string
	Server        HybridKEXLists
	ServerConfig  []byte
}

// AssessHybridController checks the negotiated library method on each
// declared controller connection. It opens no connection, issues no request
// and changes neither the controller settings nor signed receipt formats.
// Host key negotiation alone cannot attest the client signature.
func AssessHybridController(mode HybridMode, route []HybridTransport, hops map[string]HybridControllerHop) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if mode > HybridRequireKEX || len(route) == 0 || len(route) > MaxAccessContexts || len(hops) != len(route) {
		return nil, ErrHybridEvidence
	}
	// Resolve library aliases in both the supported and configured lists.
	installed := ssh.Config{KeyExchanges: ssh.SupportedAlgorithms().KeyExchanges}
	installed.SetDefaults()
	config := sshAccessTransportConfig(ssh.SupportedAlgorithms())
	config.SetDefaults()
	evidence := make([]HybridHopEvidence, len(route))
	dumps := make(map[string][]byte, len(route))
	seen := make(map[string]bool, len(route))
	for i, transport := range route {
		if transport.Client != HybridController || len(transport.ID) > 63 || !contextID.MatchString(transport.ID) {
			return nil, ErrHybridEvidence
		}
		h := hops[transport.ID]
		if h.Client == nil || h.Client.Conn == nil || len(h.SessionSHA256) != 64 ||
			!lowerDigest.MatchString(h.SessionSHA256) || seen[h.SessionSHA256] {
			return nil, ErrHybridEvidence
		}
		metadata, ok := h.Client.Conn.(ssh.AlgorithmsConnMetadata)
		if !ok {
			return nil, ErrHybridEvidence
		}
		session := h.Client.SessionID()
		if len(session) == 0 || digestBytes(session) != h.SessionSHA256 {
			return nil, ErrHybridEvidence
		}
		seen[h.SessionSHA256] = true
		negotiated := metadata.Algorithms()
		evidence[i] = HybridHopEvidence{
			Transport: transport,
			Client:    HybridKEXLists{Installed: installed.KeyExchanges, Effective: config.KeyExchanges, Offered: h.ClientOffer},
			Server:    h.Server,
			Fresh:     &HybridNegotiation{KEX: negotiated.KeyExchange, ServerSignature: negotiated.HostKey},
		}
		dumps[transport.ID] = h.ServerConfig
	}
	return AssessHybridSSHWithServerConfig(mode, route, evidence, dumps)
}
