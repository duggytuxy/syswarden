//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"errors"
	"net"
	"os"
	"slices"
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

// Use the actual controller authentication routine on a local socket pair.
// No TCP connection, listener, external command or persistent key is needed.
func controllerHandshake(t *testing.T, method string) HybridControllerHop {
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
	host := sshProbeSigner(t)
	key, clientKey := sshProbeIdentity(t)
	peer, _, signer, err := prepareSSHAccessPeer(sshAccessPeer{
		Address: "192.0.2.1:22", User: "administrator", HostKey: host.PublicKey().Marshal(), Identity: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{method}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != peer.User || !bytes.Equal(k.Marshal(), clientKey.PublicKey().Marshal()) {
				return nil, errors.New("unrecognized test key")
			}
			return nil, nil
		},
	}
	server.AddHostKey(host)
	ready := make(chan error, 1)
	go func() {
		_, _, _, err := ssh.NewServerConn(ends[1], server)
		ready <- err
	}()
	client, digest, err := authenticateSSHAccess(ends[0], peer, signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	// Model independently collected offers and effective daemon settings
	// from the fixture configuration. Only the negotiation is observed.
	c := sshAccessTransportConfig(ssh.SupportedAlgorithms())
	c.SetDefaults()
	s := server.Config
	s.SetDefaults()
	return HybridControllerHop{
		Client: client, SessionSHA256: digest, ClientOffer: c.KeyExchanges,
		Server:       hybridLists(s.KeyExchanges...),
		ServerConfig: []byte("port 22\naddressfamily any\nkexalgorithms " + strings.Join(s.KeyExchanges, ",") + "\n"),
	}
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
