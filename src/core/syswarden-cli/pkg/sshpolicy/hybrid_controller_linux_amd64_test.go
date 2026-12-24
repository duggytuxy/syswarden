//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// The endpoints are anonymous. No system socket address lookup is needed.
type controllerStream struct{ *os.File }

func (controllerStream) LocalAddr() net.Addr  { return &net.UnixAddr{Net: "unix"} }
func (controllerStream) RemoteAddr() net.Addr { return &net.UnixAddr{Net: "unix"} }

func controllerSockets(t *testing.T) [2]net.Conn {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ends [2]net.Conn
	for i, fd := range pair {
		conn := controllerStream{os.NewFile(uintptr(fd), "controller-test")}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		ends[i] = conn
	}
	return ends
}

func controllerHandshake(t *testing.T, method string) HybridControllerHop {
	t.Helper()
	hop, _, _, _ := controllerHandshakeOn(t, controllerSockets(t), "192.0.2.1:22", method)
	return hop
}

// Use the actual controller authentication routine on either the outer
// socket pair or a forwarded channel. No listener or persistent keys.
func controllerHandshakeOn(t *testing.T, ends [2]net.Conn, address, method string) (HybridControllerHop, <-chan ssh.NewChannel, []byte, HybridServerAuthentication) {
	t.Helper()
	hop, channels, pin, record := controllerPinnedHandshake(t, ends, address, method)
	return hop, channels, pin.ClientKey, record
}

func controllerPinnedHandshake(t *testing.T, ends [2]net.Conn, address, method string) (HybridControllerHop, <-chan ssh.NewChannel, sshAccessPin, HybridServerAuthentication) {
	t.Helper()
	host := sshProbeSigner(t)
	key, clientKey := sshProbeIdentity(t)
	peer, _, signer, err := prepareSSHAccessPeer(sshAccessPeer{
		Address: address, User: "administrator", HostKey: host.PublicKey().Marshal(), Identity: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	var verified, verifiedKey string
	server := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{method}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != peer.User || !bytes.Equal(k.Marshal(), clientKey.PublicKey().Marshal()) {
				return nil, errors.New("unrecognized test key")
			}
			return nil, nil
		},
		VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, p *ssh.Permissions, algorithm string) (*ssh.Permissions, error) {
			verified = algorithm
			verifiedKey = digestBytes(key.Marshal())
			return p, nil
		},
	}
	server.AddHostKey(host)
	type accepted struct {
		conn     *ssh.ServerConn
		channels <-chan ssh.NewChannel
		err      error
	}
	ready := make(chan accepted, 1)
	go func() {
		conn, channels, requests, err := ssh.NewServerConn(ends[1], server)
		ready <- accepted{conn, channels, err}
		if err == nil {
			ssh.DiscardRequests(requests)
		}
	}()
	client, digest, err := authenticateSSHAccess(ends[0], peer, signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	remote := <-ready
	if remote.err != nil {
		t.Fatal(remote.err)
	}
	t.Cleanup(func() { _ = remote.conn.Close() })
	if verified != ssh.KeyAlgoED25519 || digestBytes(remote.conn.SessionID()) != digest {
		t.Fatal("server authentication record does not match the controller session")
	}
	// Model independently collected offers and effective daemon settings
	// from the fixture configuration. Only the negotiation is observed.
	c := sshAccessTransportConfig(ssh.SupportedAlgorithms())
	c.SetDefaults()
	s := server.Config
	s.SetDefaults()
	negotiated := remote.conn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
	record := HybridServerAuthentication{
		SessionSHA256: digestBytes(remote.conn.SessionID()), KeyExchange: negotiated.KeyExchange,
		HostKey: negotiated.HostKey, ClientKeySHA256: verifiedKey, ClientSignature: verified,
	}
	return HybridControllerHop{
		Client: client, SessionSHA256: digest, ClientOffer: c.KeyExchanges,
		Server:       hybridLists(s.KeyExchanges...),
		ServerConfig: []byte("port 22\naddressfamily any\nkexalgorithms " + strings.Join(s.KeyExchanges, ",") + "\n"),
	}, remote.channels, sshAccessPin{address, peer.User, peer.HostKey, clientKey.PublicKey().Marshal()}, record
}

// The next fixture server consumes the actual direct-tcpip channel.
// The outer socket pair bounds all reads and writes in the chain.
type controllerChannel struct{ ssh.Channel }

func (controllerChannel) LocalAddr() net.Addr              { return &net.UnixAddr{Net: "unix"} }
func (controllerChannel) RemoteAddr() net.Addr             { return &net.UnixAddr{Net: "unix"} }
func (controllerChannel) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (controllerChannel) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (controllerChannel) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

func controllerForward(t *testing.T, hop HybridControllerHop, channels <-chan ssh.NewChannel, address string, allow bool) [2]net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	result := make(chan dialResult, 1)
	go func() {
		conn, err := hop.Client.DialContext(ctx, "tcp", address)
		result <- dialResult{conn, err}
	}()
	var incoming ssh.NewChannel
	select {
	case incoming = <-channels:
	case <-ctx.Done():
		t.Fatal("no forwarding request")
	}
	var destination struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if incoming == nil || incoming.ChannelType() != "direct-tcpip" ||
		ssh.Unmarshal(incoming.ExtraData(), &destination) != nil ||
		net.JoinHostPort(destination.Host, strconv.FormatUint(uint64(destination.Port), 10)) != address {
		t.Fatal("unexpected forwarding request")
	}
	if !allow {
		if err := incoming.Reject(ssh.Prohibited, "forwarding disabled"); err != nil {
			t.Fatal(err)
		}
		dial := <-result
		var refused *ssh.OpenChannelError
		if dial.conn != nil || !errors.As(dial.err, &refused) || refused.Reason != ssh.Prohibited {
			t.Fatal("expected explicit forwarding refusal", dial.err)
		}
		return [2]net.Conn{}
	}
	channel, requests, err := incoming.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	dial := <-result
	if dial.err != nil {
		t.Fatal(dial.err)
	}
	return [2]net.Conn{dial.conn, controllerChannel{channel}}
}

func TestHybridControllerForwardedNegotiations(t *testing.T) {
	route := []HybridTransport{{"entry", HybridController}, {"middle", HybridController}, {"target", HybridController}}
	addresses := []string{"192.0.2.1:22", "192.0.2.2:22", "192.0.2.3:22"}
	for _, scenario := range []string{"hybrid", "classical middle", "forward denied"} {
		t.Run(scenario, func(t *testing.T) {
			hops := make(map[string]HybridControllerHop)
			keys := make(map[string][]byte)
			servers := make(map[string]HybridServerAuthentication)
			ends := controllerSockets(t)
			for i, transport := range route {
				method := testMLKEM
				if i == 1 && scenario == "classical middle" {
					method = testClassical
				}
				hop, channels, key, server := controllerHandshakeOn(t, ends, addresses[i], method)
				hops[transport.ID] = hop
				keys[transport.ID], servers[transport.ID] = key, server
				if i == len(route)-1 {
					break
				}
				allow := i != 1 || scenario != "forward denied"
				ends = controllerForward(t, hop, channels, addresses[i+1], allow)
				if !allow {
					if got, err := AssessHybridController(HybridRequireKEX, route, hops); got != nil || !errors.Is(err, ErrHybridEvidence) {
						t.Fatal("partial route returned a review", got, err)
					}
					return
				}
			}
			got, err := AssessHybridController(HybridRequireKEX, route, hops)
			if len(got) != 3 || got[0].KEX != KEXHybrid || got[2].KEX != KEXHybrid {
				t.Fatal("missing hybrid entry or destination", got, err)
			}
			for _, review := range got {
				if review.ServerAuthentication != HybridAuthClassical || review.ClientAuthentication != HybridAuthUnavailable {
					t.Fatal("server fixture evidence leaked into the controller review")
				}
			}
			bound, boundErr := AssessHybridControllerWithServerEvidence(HybridRequireKEX, route, hops, keys, servers)
			if !errors.Is(boundErr, err) || len(bound) != len(route) {
				t.Fatal("authentication changed the key exchange decision", boundErr)
			}
			for i, review := range bound {
				if review.KEX != got[i].KEX || review.ServerAuthentication != HybridAuthClassical || review.ClientAuthentication != HybridAuthClassical {
					t.Fatal("incorrect authentication scope")
				}
			}
			if scenario == "classical middle" {
				if !errors.Is(err, ErrHybridKEXPolicy) || got[1].KEX != KEXClassical {
					t.Fatal("required route ignored a classical middle hop", got, err)
				}
				got, err = AssessHybridController(HybridPreferKEX, route, hops)
				if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback {
					t.Fatal("classical fallback missing", got, err)
				}
			} else if err != nil || got[1].KEX != KEXHybrid {
				t.Fatal("complete hybrid route refused", got, err)
			}
		})
	}
}

func TestHybridControllerRejectsCrossSessionAuthentication(t *testing.T) {
	route := []HybridTransport{{"entry", HybridController}, {"target", HybridController}}
	hops := make(map[string]HybridControllerHop)
	keys := make(map[string][]byte)
	servers := make(map[string]HybridServerAuthentication)
	for _, step := range route {
		hops[step.ID], _, keys[step.ID], servers[step.ID] = controllerHandshakeOn(t, controllerSockets(t), "192.0.2.1:22", testMLKEM)
	}
	if got, err := AssessHybridControllerWithServerEvidence(HybridDisabled, route, nil, nil, nil); err != nil || got != nil {
		t.Fatal("disabled policy requested evidence")
	}
	if got, err := AssessHybridControllerWithServerEvidence(HybridObserve, route, hops, keys, servers); err != nil ||
		len(got) != 2 || got[0].ClientAuthentication != HybridAuthClassical || got[1].ClientAuthentication != HybridAuthClassical {
		t.Fatal("valid independent observations refused", err)
	}
	check := func() {
		t.Helper()
		if got, err := AssessHybridControllerWithServerEvidence(HybridObserve, route, hops, keys, servers); !errors.Is(err, ErrHybridEvidence) || got != nil {
			t.Fatal("invalid authentication evidence produced a review", got, err)
		}
	}
	target := servers["target"]
	keys["extra"] = keys["entry"]
	check()
	delete(keys, "extra")
	delete(servers, "target")
	check()
	for _, mutate := range []func(*HybridServerAuthentication){
		func(r *HybridServerAuthentication) { r.SessionSHA256 = servers["entry"].SessionSHA256 },
		func(r *HybridServerAuthentication) { r.KeyExchange = testClassical },
		func(r *HybridServerAuthentication) { r.HostKey = ssh.KeyAlgoECDSA256 },
		func(r *HybridServerAuthentication) { r.ClientKeySHA256 = servers["entry"].ClientKeySHA256 },
		func(r *HybridServerAuthentication) { r.ClientSignature = ssh.KeyAlgoRSASHA512 },
		func(r *HybridServerAuthentication) { r.ClientSignature = "" },
	} {
		row := target
		mutate(&row)
		servers["target"] = row
		check()
	}
	servers["target"] = target
	keys["target"] = keys["entry"]
	check()
	keys["target"] = []byte("not a public key")
	target.ClientKeySHA256 = digestBytes(keys["target"])
	servers["target"] = target
	check()
}

func TestHybridControllerNegotiations(t *testing.T) {
	route := []HybridTransport{{"jump", HybridController}, {"target", HybridController}}
	if got, err := AssessHybridController(HybridDisabled, route, nil); err != nil || got != nil {
		t.Fatal("disabled policy required a handshake")
	}
	hybrid := controllerHandshake(t, testMLKEM)
	classical := controllerHandshake(t, testClassical)
	single, err := AssessHybridController(HybridRequireKEX, route[1:], map[string]HybridControllerHop{"target": hybrid})
	if err != nil || len(single) != 1 || single[0].KEX != KEXHybrid || single[0].NegotiatedKEX != testMLKEM ||
		single[0].ServerAuthentication != HybridAuthClassical || single[0].ClientAuthentication != HybridAuthUnavailable {
		t.Fatal("controller handshake lost algorithm separation", single, err, hybrid.ClientOffer)
	}
	hops := map[string]HybridControllerHop{"jump": classical, "target": hybrid}
	got, err := AssessHybridController(HybridPreferKEX, route, hops)
	if err != nil || len(got) != 2 || got[0].KEX != KEXClassicalFallback || got[1].KEX != KEXHybrid {
		t.Fatal("legacy hop was not reported separately", got, err)
	}
	got, err = AssessHybridController(HybridRequireKEX, route, hops)
	if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 2 || got[0].KEX != KEXClassical || got[1].KEX != KEXHybrid {
		t.Fatal("target hid a classical hop", got, err)
	}
	for _, fault := range []string{"same session", "another digest", "missing client", "changed offer", "settings", "contradictory offer"} {
		t.Run(fault, func(t *testing.T) {
			bad := hybrid
			switch fault {
			case "same session":
				bad = classical
			case "another digest":
				bad.SessionSHA256 = strings.Repeat("a", 64)
			case "missing client":
				bad.Client = nil
			case "changed offer":
				bad.ClientOffer = slices.Clone(bad.ClientOffer)
				slices.Reverse(bad.ClientOffer)
			case "settings":
				bad.ServerConfig = classical.ServerConfig
			case "contradictory offer":
				bad.Server, bad.ServerConfig = classical.Server, classical.ServerConfig
			}
			input := map[string]HybridControllerHop{"jump": classical, "target": bad}
			if got, err := AssessHybridController(HybridRequireKEX, route, input); !errors.Is(err, ErrHybridEvidence) || got != nil {
				t.Fatal("invalid controller input returned diagnostics", got, err)
			}
		})
	}
}
