//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func hybridFixtureWire(t *testing.T, data any) []byte {
	t.Helper()
	wire, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// The signed receipt and challenge responses are synthetic. Session IDs,
// signatures and exchanges come from authenticated anonymous socket pairs.
func hybridReceiptFixture(t *testing.T, restored bool, jumpMethod string) (HybridAccessPins, HybridAccessExchange, time.Time) {
	t.Helper()
	now := time.Unix(1800000000, 0)
	public, private := receiptController(t)
	defer clear(private)
	const local = "192.0.2.10"
	const remote = "192.0.2.12"
	direct, _, directPin, first := controllerPinnedHandshake(t, controllerSockets(t), local+":22", testMLKEM)
	jump, channels, jumpPin, middle := controllerPinnedHandshake(t, controllerSockets(t), "192.0.2.11:22", jumpMethod)
	channel := controllerForward(t, jump, channels, remote+":22", true)
	target, _, targetPin, last := controllerPinnedHandshake(t, channel, remote+":22", testMLKEM)
	hop := func(id string, via bool, h HybridControllerHop, pin sshAccessPin, auth HybridServerAuthentication) HybridAccessHop {
		return HybridAccessHop{
			ContextID: id, HostKeySHA256: digestBytes(pin.HostKey), Jump: via, ClientOffer: h.ClientOffer,
			Server: h.Server, ServerConfig: h.ServerConfig, Authentication: auth,
		}
	}
	exchange := HybridAccessExchange{Hops: []HybridAccessHop{
		hop("direct", false, direct, directPin, first), hop("forwarded", true, jump, jumpPin, middle),
		hop("forwarded", false, target, targetPin, last),
	}}
	address := "192.0.2.9"
	routes := []sshAccessRequestRoute{
		{accessContext{"direct", "direct", directPin.User, address, address, local, 22}, directPin, nil},
		{accessContext{"forwarded", "proxyjump", targetPin.User, address, address, remote, 22}, targetPin, &jumpPin},
	}
	enrolled := []sshAccessAuthorityRoute{{"forwarded", targetPin, &jumpPin}, {"direct", directPin, nil}}
	hash := func(label string) string { return digestBytes([]byte(label)) }
	pins := HybridAccessPins{PlanSHA256: hash("plan")}
	parse := parseSSHAccessRequest
	request := sshAccessRequest{1, sshAccessRequestDomain, hash("transaction"), pins.PlanSHA256, hash("intent"), hash("target"), hash("assessment"), routes}
	start, end := now.Unix()-10, now.Unix()+180
	if restored {
		pins.RecoverySHA256 = hash("recovery")
		parse = normalizedSSHRestoredAccessRequest
		exchange.Enrollment = hybridFixtureWire(t, sshRestoredAccessAuthorityDocument{
			1, sshRestoredAccessAuthorityDomain, "restoration-access", pins.PlanSHA256, pins.RecoverySHA256, public, enrolled, start, end})
		exchange.Request = hybridFixtureWire(t, sshRestoredAccessRequest{
			1, sshRestoredAccessRequestDomain, request.Transaction, request.Plan, pins.RecoverySHA256,
			request.Intent, hash("restored"), request.Target, request.Assessment, routes})
	} else {
		exchange.Enrollment = hybridFixtureWire(t, sshAccessAuthorityDocument{
			1, sshAccessAuthorityDomain, "activation-access", pins.PlanSHA256, public, enrolled, start, end})
		exchange.Request = hybridFixtureWire(t, request)
	}
	pins.EnrollmentSHA256, pins.RequestSHA256 = digestBytes(exchange.Enrollment), digestBytes(exchange.Request)
	var err error
	exchange.Challenge, err = newSSHAccessChallengeWithParser(exchange.Request, pins.RequestSHA256, public, now, time.Minute, parse)
	if err != nil {
		t.Fatal(err)
	}
	pins.ChallengeSHA256 = digestBytes(exchange.Challenge)
	exchange.Receipt = signHybridFixtureReceipt(t, request, pins, private, now, first, middle, last)
	pins.ReceiptSHA256 = digestBytes(exchange.Receipt)
	return pins, exchange, now
}

func signHybridFixtureReceipt(t *testing.T, request sshAccessRequest, pins HybridAccessPins, private ed25519.PrivateKey,
	now time.Time, first, middle, last HybridServerAuthentication) []byte {
	t.Helper()
	id := func(pin sshAccessPin) sshAccessIdentity {
		return sshAccessIdentity{pin.Address, pin.User, digestBytes(pin.HostKey), digestBytes(pin.ClientKey)}
	}
	batch := sshAccessBatchObservation{RequestSHA256: pins.RequestSHA256, RecoveryRequired: true}
	for _, route := range request.Routes {
		binding := sshAccessBinding{request.Transaction, request.Plan, request.Intent, request.Target, pins.RequestSHA256, route.Access}
		var via *sshAccessIdentity
		session, intermediate := first.SessionSHA256, ""
		if route.Jump != nil {
			j := id(*route.Jump)
			via = &j
			session, intermediate = last.SessionSHA256, middle.SessionSHA256
		}
		bound, err := sshAccessBindingDigest(binding, id(route.Target), via)
		if err != nil {
			t.Fatal(err)
		}
		batch.Observations = append(batch.Observations, sshAccessObservation{bound, digestBytes([]byte(route.Access.ID)), session, intermediate, true})
	}
	payload := hybridFixtureWire(t, sshAccessReceipt{1, sshAccessReceiptDomain, pins.ChallengeSHA256, now.Unix(), now.Unix(), batch})
	return hybridFixtureWire(t, sshAccessSignedReceipt{payload, ed25519.Sign(private, payload)})
}

func refuseHybridReceipt(t *testing.T, pins HybridAccessPins, exchange HybridAccessExchange, now time.Time) {
	t.Helper()
	got, err := AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
	if got != nil || err != ErrHybridEvidence {
		t.Fatal("invalid receipt or transport produced a partial comparison")
	}
}

func TestHybridAccessReceiptRequiresSeparateRestorationAuthority(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testMLKEM)
		before := bytes.Clone(exchange.Receipt)
		got, err := AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || !bytes.Equal(before, exchange.Receipt) {
			t.Fatal("valid signed comparison refused or mutated", err)
		}
		for _, h := range got {
			if h.KEX != KEXHybrid || h.ClientAuthentication != HybridAuthClassical || h.ServerAuthentication != HybridAuthClassical {
				t.Fatal("key exchange conflated with authentication")
			}
		}
		other := pins
		other.RecoverySHA256 = strings.Repeat("a", 64)
		refuseHybridReceipt(t, other, exchange, now)
		if restored {
			other.RecoverySHA256 = ""
			refuseHybridReceipt(t, other, exchange, now)
		}
		refuseHybridReceipt(t, pins, exchange, now.Add(time.Minute))
		for _, value := range []any{pins, exchange, exchange.Hops[0]} {
			if string(hybridFixtureWire(t, value)) != "{}" {
				t.Fatal("private receipt material became exportable")
			}
		}
	}
	if got, err := AssessHybridAccessReceipt(HybridDisabled, HybridAccessPins{}, HybridAccessExchange{}, time.Time{}); err != nil || got != nil {
		t.Fatal("disabled policy requested controller inputs")
	}
}

func TestHybridAccessReceiptRejectsReboundAdministratorKeys(t *testing.T) {
	pins, exchange, now := hybridReceiptFixture(t, true, testMLKEM)
	for _, change := range []string{"host", "client", "missing jump", "unknown context", "late enrollment", "short enrollment", "plan", "receipt"} {
		t.Run(change, func(t *testing.T) {
			p, x := pins, exchange
			var doc sshRestoredAccessAuthorityDocument
			if err := json.Unmarshal(x.Enrollment, &doc); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "host":
				doc.Routes[0].Target.HostKey = doc.Routes[1].Target.HostKey
			case "client":
				doc.Routes[0].Jump.ClientKey = doc.Routes[1].Target.ClientKey
			case "missing jump":
				doc.Routes[0].Jump = nil
			case "unknown context":
				doc.Routes[0].ContextID = "other"
			case "late enrollment":
				doc.NotBefore = now.Unix() + 1
			case "short enrollment":
				doc.ExpiresAt = now.Unix() + 59
			case "plan":
				doc.PlanSHA256 = strings.Repeat("a", 64)
				p.PlanSHA256 = doc.PlanSHA256
			case "receipt":
				x.Receipt = bytes.Clone(x.Receipt)
				x.Receipt[len(x.Receipt)-6] ^= 1
				p.ReceiptSHA256 = digestBytes(x.Receipt)
			}
			x.Enrollment = hybridFixtureWire(t, doc)
			p.EnrollmentSHA256 = digestBytes(x.Enrollment)
			refuseHybridReceipt(t, p, x, now.Add(2*time.Second))
		})
	}
}

func TestHybridAccessReceiptBindsEveryNegotiatedHop(t *testing.T) {
	pins, exchange, now := hybridReceiptFixture(t, false, testClassical)
	got, err := AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
	if err != ErrHybridKEXPolicy || len(got) != 3 || got[1].KEX != KEXClassical {
		t.Fatal("classical bastion did not prevent a required comparison")
	}
	got, err = AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
	if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback {
		t.Fatal("classical fallback was not visible")
	}
	for _, change := range []string{"context", "jump", "host key", "client key", "host method", "client method",
		"session", "exchange", "port", "family", "missing", "extra", "reordered"} {
		t.Run(change, func(t *testing.T) {
			x := exchange
			x.Hops = append([]HybridAccessHop{}, exchange.Hops...)
			last := &x.Hops[2]
			switch change {
			case "context":
				last.ContextID = "other"
			case "jump":
				last.Jump = true
			case "host key":
				last.HostKeySHA256 = x.Hops[0].HostKeySHA256
			case "client key":
				last.Authentication.ClientKeySHA256 = x.Hops[0].Authentication.ClientKeySHA256
			case "host method":
				last.Authentication.HostKey = "rsa-sha2-512"
			case "client method":
				last.Authentication.ClientSignature = "rsa-sha2-512"
			case "session":
				last.Authentication.SessionSHA256 = x.Hops[0].Authentication.SessionSHA256
			case "exchange":
				last.Authentication.KeyExchange = testClassical
			case "port":
				last.ServerConfig = bytes.Replace(last.ServerConfig, []byte("port 22"), []byte("port 2022"), 1)
			case "family":
				last.ServerConfig = bytes.Replace(last.ServerConfig, []byte("any"), []byte("inet6"), 1)
			case "missing":
				x.Hops = x.Hops[:2]
			case "extra":
				x.Hops = append(x.Hops, *last)
			case "reordered":
				x.Hops[1], x.Hops[2] = x.Hops[2], x.Hops[1]
			}
			refuseHybridReceipt(t, pins, x, now)
		})
	}
}

func TestHybridAccessReceiptUsesExplicitListeners(t *testing.T) {
	pins, exchange, now := hybridReceiptFixture(t, true, testMLKEM)
	for _, tc := range []struct {
		name, config string
		want         bool
	}{
		{"older dump", "port 22\n", true},
		{"exact", "port 22\nlistenaddress 192.0.2.12:22\n", true},
		{"override", "port 2222\nlistenaddress 192.0.2.12:22\n", true},
		{"wildcard", "port 2222\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:22\n", true},
		{"another address", "port 22\nlistenaddress 192.0.2.11:22\n", false},
		{"another port", "port 22\nlistenaddress 192.0.2.12:2222\n", false},
		{"wrong wildcard port", "port 22\nlistenaddress 0.0.0.0:2222\n", false},
		{"wrong wildcard family", "port 22\nlistenaddress [::]:22\n", false},
		{"ambiguous", "port 22\nlistenaddress 0.0.0.0:22\nlistenaddress 192.0.2.12:22\n", false},
		{"malformed sibling", "port 22\nlistenaddress 192.0.2.12:22\nlistenaddress [::]:022\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := exchange
			x.Hops = append([]HybridAccessHop{}, exchange.Hops...)
			x.Hops[2].ServerConfig = bytes.Replace(x.Hops[2].ServerConfig, []byte("port 22\n"), []byte(tc.config), 1)
			if !tc.want {
				refuseHybridReceipt(t, pins, x, now)
				return
			}
			if got, err := AssessHybridAccessReceipt(HybridRequireKEX, pins, x, now); err != nil || len(got) != 3 {
				t.Fatal("matching explicit listener refused", err)
			}
		})
	}
	endpoint := netip.MustParseAddrPort("[2001:db8::1]:2222")
	for listener, want := range map[string]bool{"[2001:db8::1]:2222": true, "[::]:2222": true, "0.0.0.0:2222": false} {
		dump := []byte("Port 22\nAddressFamily any\nListenAddress " + listener + "\nKexAlgorithms " + testMLKEM + "\n")
		if matchesHybridEndpointConfig(dump, endpoint, HybridHopEvidence{Server: HybridKEXLists{Effective: []string{testMLKEM}}}, "administrator", "", nil) != want {
			t.Fatal("incorrect IPv6 endpoint match")
		}
	}
}

// Public pins are enough for target-side issuance. Keep these fixtures
// independent of listener permissions.
func hybridFixturePeers(t *testing.T) (*sshProbeFixture, *sshProbeFixture) {
	t.Helper()
	peer := func(address string) *sshProbeFixture {
		identity, _ := sshProbeIdentity(t)
		return &sshProbeFixture{
			binding: sshAccessBinding{Access: accessContext{"administrator", "direct", "administrator", "controller.example", "192.0.2.9", address, 22}},
			peer:    sshAccessPeer{address + ":22", "administrator", sshProbeSigner(t).PublicKey().Marshal(), identity},
		}
	}
	return peer("192.0.2.10"), peer("192.0.2.11")
}

func TestSSHChallengeIssuanceCannotPredateEnrollment(t *testing.T) {
	for _, restored := range []bool{false, true} {
		target, jump := hybridFixturePeers(t)
		var x *sshIssuanceFixture
		var recovery string
		var issue func() (sshAccessIssuanceResult, error)
		if restored {
			r, pins := restoredAccessBaseWithPeers(t, false, target, jump)
			r.prepareRequest(t, pins)
			x, recovery = r.sshIssuanceFixture, r.recovery
			issue = func() (sshAccessIssuanceResult, error) { return r.issue(t.Context(), digestBytes(x.request)) }
		} else {
			x = accessIssuanceFixtureWithPeers(t, target, jump)
			issue = func() (sshAccessIssuanceResult, error) { return x.issue(t.Context(), digestBytes(x.request)) }
		}
		// The separate authority clock sees a current enrollment. The issue
		// clock still cannot backdate a challenge into an earlier window.
		clock := func() time.Time { return time.Unix(x.authority.notBefore-1, 0) }
		var result sshAccessIssuanceResult
		var err error
		name := sshAccessIssuanceName
		if restored {
			name = sshRestoredAccessIssuanceName
			result, err = issueSSHAuthorizedRestoredAccessChallenge(t.Context(), x.journal, x.plan.summary.PlanSHA256, recovery,
				x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority, digestBytes(x.request), 2*time.Minute, clock)
		} else {
			result, err = issueSSHAuthorizedAccessChallenge(t.Context(), x.journal, x.plan.summary.PlanSHA256,
				x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority, digestBytes(x.request), 2*time.Minute, clock)
		}
		if !errors.Is(err, ErrInventoryUnsafe) || result.IssuanceDurable || result.RecoveryRequired || len(result.Challenge) != 0 {
			t.Fatal("early challenge published", err)
		}
		if _, err := x.journal.readRecord(name); err == nil {
			t.Fatal("an early challenge occupied a recovery slot")
		}
		valid, err := issue()
		if err != nil || !valid.IssuanceDurable || !valid.RecoveryRequired || len(valid.Challenge) == 0 {
			t.Fatal("fresh challenge refused after safe rejection", err)
		}
	}
}

func TestHybridAccessReceiptRejectsContradictoryAuthentication(t *testing.T) {
	x := newHybridActivationFixture(t, testClassical, true)
	pins := x.pins.HybridAccessPins
	record, _, err := readSSHAccessIssuance(t.Context(), x.journal, pins.PlanSHA256, x.deps.parserDigest, x.authority,
		x.pins.IssuanceSHA256, x.pins.IssuanceImageSHA256, func() time.Time { return x.now })
	if err != nil {
		t.Fatal(err)
	}
	exchange := HybridAccessExchange{x.authority.image.data, record.Request, record.Challenge, x.receipt, x.hops}
	const valid = "hostkeyalgorithms rsa-sha2-512,ssh-ed25519\npubkeyauthentication yes\npubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-256\n"
	for i := range exchange.Hops {
		h := &exchange.Hops[i]
		original := string(h.ServerConfig)
		for _, incompatible := range []string{
			"hostkeyalgorithms rsa-sha2-512\n",
			"hostkeyalgorithms ssh-ed25519,ssh-ed25519\n",
			"pubkeyauthentication no\n",
			"pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com\n",
			"pubkeyacceptedkeytypes rsa-sha2-256\n",
			"pubkeyacceptedalgorithms +ssh-ed25519,ssh-ed25519\n",
			valid + "pubkeyacceptedkeytypes ssh-ed25519\n",
			valid + "pubkeyauthentication yes\n",
		} {
			h.ServerConfig = []byte(original + incompatible)
			refuseHybridReceipt(t, pins, exchange, x.now)
		}
		h.ServerConfig = []byte(original + valid)
	}
	if got, err := AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, x.now); err != ErrHybridKEXPolicy || len(got) != 3 || got[1].KEX != KEXClassical {
		t.Fatal("valid authentication hid the classical jump", err)
	}
	// A caller lacking client signature evidence cannot infer it from
	// either a positive or a negative server setting.
	route := []HybridTransport{{"direct", HybridController}}
	evidence := []HybridHopEvidence{hybridFixture(route[0])}
	const dump = "Port 22\nAddressFamily inet\nKexAlgorithms " + testSNTRUP + "," + testMLKEM + "\nHostKeyAlgorithms ssh-ed25519\nPubkeyAuthentication no\n"
	dumps := map[string][]byte{"direct": []byte(dump)}
	got, err := AssessHybridSSHWithServerConfig(HybridRequireKEX, route, evidence, dumps)
	if err != nil || len(got) != 1 || got[0].ClientAuthentication != HybridAuthUnavailable {
		t.Fatal("inferred client authentication from the daemon dump", err)
	}
	evidence[0].Fresh.ClientSignature = "ssh-ed25519"
	if got, err := AssessHybridSSHWithServerConfig(HybridRequireKEX, route, evidence, dumps); !errors.Is(err, ErrHybridEvidence) || got != nil {
		t.Fatal("disabled public key authentication accepted", err)
	}
}

func TestHybridReceiptRequiresControllerAuthenticationPath(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		for i := range exchange.Hops {
			h := &exchange.Hops[i]
			original := string(h.ServerConfig)
			for _, methods := range []string{
				"password", "keyboard-interactive:pam", "publickey,publickey",
				"publickey,keyboard-interactive:pam password", "password,publickey", "any publickey",
				"publickey,", "publickey  password", "publickey unknown", "publickey\nauthenticationmethods publickey",
			} {
				h.ServerConfig = []byte(original + "authenticationmethods " + methods + "\n")
				refuseHybridReceipt(t, pins, exchange, now)
			}
			h.ServerConfig = []byte(original + "authenticationmethods password,keyboard-interactive:pam publickey\n")
		}
		got, err := AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
		if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 || got[1].KEX != KEXClassical {
			t.Fatal("compatible method hid the jump fallback", err)
		}
	}
	route := []HybridTransport{{"direct", HybridOperator}}
	evidence := []HybridHopEvidence{hybridFixture(route[0])}
	evidence[0].Fresh.ClientSignature = "ssh-ed25519"
	const config = "Port 22\nAddressFamily inet\nKexAlgorithms " + testSNTRUP + "," + testMLKEM + "\nAuthenticationMethods "
	for _, methods := range []string{"any", "publickey,keyboard-interactive:pam", "password publickey,publickey"} {
		dumps := map[string][]byte{"direct": []byte(config + methods + "\n")}
		got, err := AssessHybridSSHWithServerConfig(HybridRequireKEX, route, evidence, dumps)
		if err != nil || len(got) != 1 || got[0].ClientAuthentication != HybridAuthClassical {
			t.Fatal("operator signature rejected for a compatible method", err)
		}
	}
}

func TestHybridReceiptRequiresForwardingToEnrolledTarget(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		jump := &exchange.Hops[1]
		original := string(jump.ServerConfig)
		for _, row := range []string{
			"disableforwarding yes", "allowtcpforwarding no", "allowtcpforwarding remote",
			"allowtcpforwarding local\nallowtcpforwarding yes", "permitopen none",
			"permitopen 192.0.2.11:22", "permitopen 192.0.2.12:2222", "permitopen *:022",
			"permitopen any\npermitopen none", "permitopen *:22 malformed", "permitopen target.example:22",
		} {
			jump.ServerConfig = []byte(original + row + "\n")
			refuseHybridReceipt(t, pins, exchange, now)
		}
		// Restrictions on the endpoint do not govern its incoming channel.
		exchange.Hops[2].ServerConfig = append(exchange.Hops[2].ServerConfig, "disableforwarding yes\npermitopen none\n"...)
		for _, row := range []string{"allowtcpforwarding local\npermitopen 192.0.2.12:22",
			"allowtcpforwarding all\npermitopen any", "disableforwarding no\npermitopen 192.0.2.12:*",
			"allowtcpforwarding yes\npermitopen [2001:db8::1]:443 *:22"} {
			jump.ServerConfig = []byte(original + row + "\n")
			got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
			if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid {
				t.Fatal("compatible forwarding lost the jump fallback", err)
			}
		}
	}
	const target = "[2001:db8::1]:2222"
	if !permitsHybridForward(sshEffective{"permitopen": {target}}, target) ||
		permitsHybridForward(sshEffective{"permitopen": {"[2001:db8::2]:2222"}}, target) {
		t.Fatal("IPv6 forwarding did not check the enrolled destination")
	}
}

func TestHybridReceiptRequiresDestinationCommandSession(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		// The jump only opens a direct TCP channel to the enrolled target.
		jump := &exchange.Hops[1]
		jump.ServerConfig = append(jump.ServerConfig, "maxsessions 0\nforcecommand internal-sftp\n"...)
		for _, i := range []int{0, 2} {
			endpoint := &exchange.Hops[i]
			original := string(endpoint.ServerConfig)
			for _, row := range []string{
				"maxsessions 0", "maxsessions 01", "maxsessions -1", "maxsessions 1\nmaxsessions 0",
				"forcecommand internal-sftp", "forcecommand private-wrapper", "forcecommand none\nforcecommand none",
			} {
				endpoint.ServerConfig = []byte(original + row + "\n")
				refuseHybridReceipt(t, pins, exchange, now)
			}
			endpoint.ServerConfig = []byte(original + "maxsessions 1\nforcecommand none\n")
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid {
			t.Fatal("forwarding-only jump or single-session destination lost its comparison", err)
		}
	}
}

func TestHybridReceiptDestinationEnvironment(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		// A forwarding-only jump never runs the destination challenge.
		jump := &exchange.Hops[1]
		jump.ServerConfig = append(jump.ServerConfig, "setenv SSH_CONNECTION=fixture\n"...)
		for _, i := range []int{0, 2} {
			h := &exchange.Hops[i]
			original := string(h.ServerConfig)
			for _, row := range []string{
				"SSH_CONNECTION=fixture", "LANG=C SSH_CONNECTION=", "LANG=C\nsetenv SSH_CONNECTION=fixture",
				"LANG=C\tSSH_CONNECTION=fixture", "LANG", "=fixture", "0VAR=value", `LANG="C"`,
			} {
				h.ServerConfig = []byte(original + "setenv " + row + "\n")
				before := bytes.Clone(h.ServerConfig)
				refuseHybridReceipt(t, pins, exchange, now)
				if !bytes.Equal(h.ServerConfig, before) {
					t.Fatal("review changed the session settings")
				}
			}
			h.ServerConfig = []byte(original + "setenv LANG=C LC_ALL=C\nsetenv LABEL_1=SSH_CONNECTION=fixture\n")
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid {
			t.Fatal("compatible session settings lost the jump fallback", err)
		}
		got, err = AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
		if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 {
			t.Fatal("compatible session settings bypassed the required policy", err)
		}
	}
}

func TestHybridReceiptRequiresEnrolledLogin(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		for i := range exchange.Hops {
			h := &exchange.Hops[i]
			original := string(h.ServerConfig)
			for _, row := range []string{
				"allowusers Administrator", "denyusers administrator", "denyusers *",
				"allowusers *\ndenyusers other administrator", "denyusers other\ndenyusers administrator",
				"allowusers administrator other@host", "allowusers administrator  other", "denyusers adm*",
			} {
				h.ServerConfig = []byte(original + row + "\n")
				refuseHybridReceipt(t, pins, exchange, now)
			}
			h.ServerConfig = []byte(original + "denyusers other\nallowusers service\nallowusers operator administrator\n")
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid {
			t.Fatal("compatible login lists lost the jump fallback", err)
		}
	}
	if !permitsHybridUser(sshEffective{"allowusers": {"*"}}, "operator") ||
		permitsHybridUser(sshEffective{"allowusers": {"administrator"}}, "operator") {
		t.Fatal("login check ignored the supplied account")
	}
}

func TestHybridReceiptRequiresVerifiedGroupMembership(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		for index := range exchange.Hops {
			h := &exchange.Hops[index]
			original := string(h.ServerConfig)
			h.ServerConfig = []byte(original + "denygroups blocked\nallowgroups other\nallowgroups support operators\n")
			refuseHybridReceipt(t, pins, exchange, now)
			group := HybridGroupObservation{
				User: "administrator", SessionSHA256: h.Authentication.SessionSHA256,
				Names: []string{"primary", "operators"}, Complete: true,
			}
			if string(hybridFixtureWire(t, group)) != "{}" {
				t.Fatal("group evidence leaked into exported data")
			}
			for _, fault := range []string{"incomplete", "empty", "large", "duplicate", "wildcard", "unlisted", "denied", "account", "session"} {
				bad := group
				switch fault {
				case "incomplete":
					bad.Complete = false
				case "empty":
					bad.Names = nil
				case "large":
					bad.Names = make([]string, 257)
				case "duplicate":
					bad.Names = []string{"operators", "operators"}
				case "wildcard":
					bad.Names = []string{"operators", "*"}
				case "unlisted":
					bad.Names = []string{"Operators"}
				case "denied":
					bad.Names = []string{"operators", "blocked"}
				case "account":
					bad.User = "other"
				case "session":
					bad.SessionSHA256 = exchange.Hops[(index+1)%len(exchange.Hops)].Authentication.SessionSHA256
				}
				h.Groups = &bad
				refuseHybridReceipt(t, pins, exchange, now)
			}
			h.Groups = &group
			valid := h.ServerConfig
			for _, rule := range []string{"denygroups *", "allowgroups ops*", "denygroups support  blocked", "denygroups primary"} {
				h.ServerConfig = []byte(string(valid) + rule + "\n")
				refuseHybridReceipt(t, pins, exchange, now)
			}
			h.ServerConfig = valid
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid {
			t.Fatal("compatible group lists lost the jump fallback", err)
		}
	}
}

func TestHybridReceiptRequiresControllerKeySource(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		for index := range exchange.Hops {
			h := &exchange.Hops[index]
			original := string(h.ServerConfig)
			for _, row := range []string{
				"authorizedkeysfile none", "authorizedkeysfile none\nauthorizedkeyscommand none",
				"authorizedkeysfile none\nauthorizedkeyscommand relative",
				"authorizedkeysfile none .ssh/authorized_keys", "authorizedkeysfile .ssh/keys\nauthorizedkeysfile none",
				"authorizedkeyscommand none\nauthorizedkeyscommand /fixture",
			} {
				h.ServerConfig = []byte(original + row + "\n")
				refuseHybridReceipt(t, pins, exchange, now)
			}
			h.ServerConfig = []byte(original + "authorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand none\n")
			if h.Jump {
				h.ServerConfig = []byte(original + "authorizedkeysfile none\nauthorizedkeyscommand /fixture %u\nauthorizedkeyscommanduser lookup\n")
			}
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback {
			t.Fatal("compatible key source lost the jump fallback", err)
		}
	}
}

func bindHybridAuthorizedKeys(t *testing.T, exchange HybridAccessExchange) []string {
	t.Helper()
	var enrollment sshAccessAuthorityDocument
	if err := json.Unmarshal(exchange.Enrollment, &enrollment); err != nil {
		t.Fatal(err)
	}
	forwarded := enrollment.Routes[0]
	route := []sshAccessPin{enrollment.Routes[1].Target, *forwarded.Jump, forwarded.Target}
	plain := make([]string, len(route))
	for i, pin := range route {
		key, err := ssh.ParsePublicKey(pin.ClientKey)
		if err != nil {
			t.Fatal(err)
		}
		plain[i] = strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
		options := "restrict,no-pty"
		if exchange.Hops[i].Jump {
			options = `no-agent-forwarding,permitopen="` + forwarded.Target.Address + `"`
		}
		h := &exchange.Hops[i]
		h.AuthorizedKey = &HybridAuthorizedKey{pin.User, h.Authentication.SessionSHA256, []byte(options + " " + plain[i] + " test\n")}
		if string(hybridFixtureWire(t, h.AuthorizedKey)) != "{}" {
			t.Fatal("authorization evidence exported")
		}
	}
	return plain
}

func TestHybridReceiptChecksAuthorizedKeyRestrictions(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		plain := bindHybridAuthorizedKeys(t, exchange)
		for i := range exchange.Hops {
			h := &exchange.Hops[i]
			original := h.AuthorizedKey
			h.AuthorizedKey = nil
			refuseHybridReceipt(t, pins, exchange, now)
			bad := *original
			h.AuthorizedKey = &bad
			bad.User = "other"
			refuseHybridReceipt(t, pins, exchange, now)
			bad = *original
			bad.SessionSHA256 = exchange.Hops[(i+1)%len(plain)].Authentication.SessionSHA256
			refuseHybridReceipt(t, pins, exchange, now)
			bad = *original
			for _, entry := range []string{
				plain[(i+1)%len(plain)], plain[i] + "\n" + plain[i], "invalid " + plain[i],
				"no-pty,no-pty " + plain[i], `command="wrapper" ` + plain[i],
				`permitopen="other:22" ` + plain[i], strings.Repeat("x", 32<<10+1),
			} {
				bad.Entry = []byte(entry)
				refuseHybridReceipt(t, pins, exchange, now)
			}
			if h.Jump {
				for _, option := range []string{"restrict", "no-port-forwarding"} {
					bad.Entry = []byte(option + " " + plain[i])
					refuseHybridReceipt(t, pins, exchange, now)
				}
			}
			h.AuthorizedKey = original
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback {
			t.Fatal("compatible per-key restrictions lost the jump fallback", err)
		}
	}
}

func TestHybridReceiptChecksBastionKeyDestinations(t *testing.T) {
	const target = `permitopen="192.0.2.12:22"`
	const extra = `permitopen="[2001:db8::1]:2222"`
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		plain := bindHybridAuthorizedKeys(t, exchange)
		jump := &exchange.Hops[1]
		entry := func(options string) {
			jump.AuthorizedKey.Entry = []byte(options + " " + plain[1] + "\n")
		}
		for _, bad := range []string{
			extra + `,permitopen="192.0.2.12:2222"`, target + "," + target,
			target + "," + extra + "," + extra, target + ",no-port-forwarding," + extra,
			target + `,permitopen="*:22"`, target + `,permitopen="other:22"`,
			target + `,permitopen="[2001:0db8::1]:2222"`, target + `,permitopen="192.0.2.13:0"`,
			target + `,permitopen=192.0.2.13:22`, extra + ",no-pty," + target + ",no-pty",
		} {
			entry(bad)
			refuseHybridReceipt(t, pins, exchange, now)
		}
		for _, options := range []string{target + ",no-pty," + extra, extra + ",no-pty," + target} {
			entry(options)
			got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
			if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback {
				t.Fatal("compatible bastion destinations lost the jump fallback", err)
			}
			got, err = AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
			if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 || got[1].KEX != KEXClassical {
				t.Fatal("bastion key bypassed the required policy", err)
			}
		}
		jump.ServerConfig = append(jump.ServerConfig, "permitopen [2001:db8::1]:2222\n"...)
		refuseHybridReceipt(t, pins, exchange, now)
	}
}

func TestHybridReceiptRequiresKeyLifetime(t *testing.T) {
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		bindHybridAuthorizedKeys(t, exchange)
		var challenge sshAccessChallenge
		if err := json.Unmarshal(exchange.Challenge, &challenge); err != nil {
			t.Fatal(err)
		}
		deadline := time.Unix(challenge.ExpiresAt, 0).UTC()
		expiry := func(at time.Time) string { return at.UTC().Format(`expiry-time="20060102150405Z"`) }
		for i := range exchange.Hops {
			key := exchange.Hops[i].AuthorizedKey
			original := string(key.Entry)
			for _, bad := range []string{
				expiry(now.Add(-time.Second)), expiry(deadline.Add(-time.Second)),
				expiry(deadline) + "," + expiry(deadline.Add(time.Hour)),
				strings.Replace(expiry(deadline), "Z", "", 1), strings.ReplaceAll(expiry(deadline), `"`, ""),
				`expiry-time="20990229000000Z"`, `expiry-time="20990101000000.5Z"`, `expiry-time="20990101Z"`,
			} {
				key.Entry = []byte(bad + "," + original)
				refuseHybridReceipt(t, pins, exchange, now)
			}
			key.Entry = []byte(expiry(deadline) + "," + original)
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, deadline.Add(-time.Second))
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback {
			t.Fatal("valid key lifetimes lost the jump fallback", err)
		}
		got, err = AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
		if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 || got[1].KEX != KEXClassical {
			t.Fatal("valid key lifetimes bypassed the required policy", err)
		}
	}
}

func TestHybridCommandOnlyLookupAccount(t *testing.T) {
	for _, tc := range []struct {
		name, rows string
		accepted   bool
	}{
		{"literal account", "authorizedkeyscommand /fixture %u\nauthorizedkeyscommanduser lookup", true},
		{"missing account", "authorizedkeyscommand /fixture", false},
		{"disabled account", "authorizedkeyscommand /fixture\nauthorizedkeyscommanduser none", false},
		{"two accounts", "authorizedkeyscommand /fixture\nauthorizedkeyscommanduser first second", false},
		{"repeated account", "authorizedkeyscommand /fixture\nauthorizedkeyscommanduser lookup\nauthorizedkeyscommanduser lookup", false},
		{"unresolved account", "authorizedkeyscommand /fixture\nauthorizedkeyscommanduser %u", false},
		{"root path", "authorizedkeyscommand /\nauthorizedkeyscommanduser lookup", false},
		{"unclean path", "authorizedkeyscommand /test/../fixture\nauthorizedkeyscommanduser lookup", false},
		{"relative path", "authorizedkeyscommand fixture\nauthorizedkeyscommanduser lookup", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte("authorizedkeysfile none\n" + tc.rows + "\n")
			before := bytes.Clone(input)
			values, err := parseEffective(input)
			if err != nil || permitsHybridKeySource(values) != tc.accepted || !bytes.Equal(input, before) {
				t.Fatal("incorrect command-only configuration review or altered dump", err)
			}
		})
	}
	values, err := parseEffective([]byte("authorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand none\n"))
	if err != nil || !permitsHybridKeySource(values) {
		t.Fatal("file-backed configuration required a lookup account", err)
	}
}

func TestHybridReceiptChecksEveryKeyFile(t *testing.T) {
	const list = ".ssh/authorized_keys %h/.ssh/keys /keys/%u /keys/%U/%%"
	for _, restored := range []bool{false, true} {
		pins, exchange, now := hybridReceiptFixture(t, restored, testClassical)
		for index := range exchange.Hops {
			h := &exchange.Hops[index]
			original := string(h.ServerConfig)
			for _, invalid := range []string{
				".ssh/authorized_keys", "NoNe", ".", "..", "/", "../other", "/keys/../file",
				"keys//file", "keys/", "keys/%", "%x/keys", "keys/\tfile", "keys/\rfile", "\"keys\"",
			} {
				h.ServerConfig = []byte(original + "authorizedkeysfile " + list + " " + invalid + "\n")
				before := bytes.Clone(h.ServerConfig)
				refuseHybridReceipt(t, pins, exchange, now)
				if !bytes.Equal(h.ServerConfig, before) {
					t.Fatal("review changed the effective configuration")
				}
			}
			h.ServerConfig = []byte(original + "authorizedkeysfile " + list + "\n")
		}
		got, err := AssessHybridAccessReceipt(HybridPreferKEX, pins, exchange, now)
		if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid {
			t.Fatal("file source review changed the negotiated methods", err)
		}
		got, err = AssessHybridAccessReceipt(HybridRequireKEX, pins, exchange, now)
		if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 || got[1].KEX != KEXClassical {
			t.Fatal("valid file settings bypassed the required policy", err)
		}
	}
}
