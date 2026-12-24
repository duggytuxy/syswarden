//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"slices"

	"golang.org/x/crypto/ssh"
)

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
	return assessHybridController(mode, route, hops, nil, nil)
}

// HybridServerAuthentication records observations from a completed server
// handshake. The client key and signature must come from verified public
// key authentication, never an offer or a preliminary key lookup.
type HybridServerAuthentication struct {
	SessionSHA256   string
	KeyExchange     string
	HostKey         string
	ClientKeySHA256 string
	ClientSignature string
}

// AssessHybridControllerWithServerEvidence compares independent server
// observations with each controller session and its approved client public
// key in SSH wire format. The caller authenticates the exports and pins.
// This does not authorize SSH activation or establish key lifecycle status.
func AssessHybridControllerWithServerEvidence(mode HybridMode, route []HybridTransport, hops map[string]HybridControllerHop,
	approved map[string][]byte, servers map[string]HybridServerAuthentication) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if len(approved) != len(route) || len(servers) != len(route) {
		return nil, ErrHybridEvidence
	}
	return assessHybridController(mode, route, hops, approved, servers)
}

func matchesHybridClientKey(wire []byte, server HybridServerAuthentication) bool {
	return matchesHybridKey(wire, server.ClientKeySHA256, server.ClientSignature)
}

func matchesHybridKey(wire []byte, digest, method string) bool {
	if len(wire) == 0 || len(wire) > 16<<10 || digestBytes(wire) != digest {
		return false
	}
	key, err := ssh.ParsePublicKey(wire)
	return err == nil && bytes.Equal(key.Marshal(), wire) && safeSSHAccessRSA(key) &&
		slices.Contains(sshAccessSignatureAlgorithms(key.Type()), method)
}

func hybridControllerLists(offer []string) HybridKEXLists {
	installed := ssh.Config{KeyExchanges: ssh.SupportedAlgorithms().KeyExchanges}
	installed.SetDefaults()
	config := sshAccessTransportConfig(ssh.SupportedAlgorithms())
	config.SetDefaults()
	return HybridKEXLists{Installed: installed.KeyExchanges, Effective: config.KeyExchanges, Offered: offer}
}

func assessHybridController(mode HybridMode, route []HybridTransport, hops map[string]HybridControllerHop,
	approved map[string][]byte, servers map[string]HybridServerAuthentication) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if mode > HybridRequireKEX || len(route) == 0 || len(route) > MaxAccessContexts || len(hops) != len(route) {
		return nil, ErrHybridEvidence
	}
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
		var verified string
		if servers != nil {
			server := servers[transport.ID]
			if server.SessionSHA256 != h.SessionSHA256 || server.KeyExchange != negotiated.KeyExchange ||
				server.HostKey == "" || server.HostKey != negotiated.HostKey ||
				!matchesHybridClientKey(approved[transport.ID], server) {
				return nil, ErrHybridEvidence
			}
			verified = server.ClientSignature
		}
		evidence[i] = HybridHopEvidence{
			Transport: transport,
			Client:    hybridControllerLists(h.ClientOffer),
			Server:    h.Server,
			Fresh: &HybridNegotiation{
				KEX: negotiated.KeyExchange, ServerSignature: negotiated.HostKey, ClientSignature: verified,
			},
		}
		dumps[transport.ID] = h.ServerConfig
	}
	return AssessHybridSSHWithServerConfig(mode, route, evidence, dumps)
}
