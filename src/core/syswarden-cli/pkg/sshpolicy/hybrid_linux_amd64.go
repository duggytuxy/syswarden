//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// HybridMode selects a read-only comparison. These values are internal to the
// development API and do not define configuration keys or authorize changes.
type HybridMode uint8

const (
	HybridDisabled HybridMode = iota
	HybridObserve
	HybridPreferKEX
	HybridRequireKEX
)

type HybridClient string

const (
	HybridOperator   HybridClient = "operator"
	HybridAutomation HybridClient = "automation"
	HybridController HybridClient = "controller"
)

// HybridTransport identifies one declared SSH connection, including each jump.
// ID is an opaque context label. Never use an address, user name or key here.
type HybridTransport struct {
	ID     string
	Client HybridClient
}

// HybridKEXLists contains exact algorithm names for one endpoint. Effective
// includes provider and system policy restrictions. Offered is the ordered
// list of actual KEX methods, excluding protocol extension markers.
type HybridKEXLists struct {
	Installed []string
	Effective []string
	Offered   []string
}

// HybridNegotiation is a caller-attested observation from the same fresh
// connection as both offers. Signature names are optional and independent.
type HybridNegotiation struct {
	KEX             string
	ServerSignature string
	ClientSignature string
}

type HybridHopEvidence struct {
	Transport HybridTransport
	Client    HybridKEXLists
	Server    HybridKEXLists
	Fresh     *HybridNegotiation
}

type HybridKEXResult string

const (
	KEXNoCommon          HybridKEXResult = "no-common-algorithm"
	KEXOfferedOnly       HybridKEXResult = "offered-only"
	KEXHybrid            HybridKEXResult = "hybrid-negotiated"
	KEXClassical         HybridKEXResult = "classical-negotiated"
	KEXClassicalFallback HybridKEXResult = "classical-fallback"
)

type HybridAuthentication string

const (
	HybridAuthUnavailable HybridAuthentication = "unavailable"
	HybridAuthClassical   HybridAuthentication = "classical-signature"
	HybridAuthUnqualified HybridAuthentication = "unqualified-signature"
)

// HybridHopReview reports one hop in declaration order. The server list alone
// cannot prove enforcement. No signature or certificate earns hybrid status.
type HybridHopReview struct {
	CommonHybridOffer         bool
	ServerEffectiveHybridOnly bool
	KEX                       HybridKEXResult
	NegotiatedKEX             string
	ServerAuthentication      HybridAuthentication
	ClientAuthentication      HybridAuthentication
}

var (
	ErrHybridEvidence  = errors.New("invalid or incomplete SSH hybrid evidence")
	ErrHybridKEXPolicy = errors.New("SSH key exchange policy unmet")
)

// AssessHybridSSH compares one declared route with independently supplied
// evidence. It cannot authenticate inputs or attest freshness. Malformed input
// discards all results. Policy refusal retains the per-hop diagnostics.
// A nil error never approves authentication, activation or client changes.
func AssessHybridSSH(mode HybridMode, route []HybridTransport, evidence []HybridHopEvidence) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if mode > HybridRequireKEX || len(route) == 0 || len(route) > MaxAccessContexts || len(route) != len(evidence) {
		return nil, ErrHybridEvidence
	}
	seen := make(map[string]bool, len(route))
	results := make([]HybridHopReview, len(route))
	var refusal error
	for i, transport := range route {
		switch transport.Client {
		case HybridOperator, HybridAutomation, HybridController:
		default:
			return nil, fmt.Errorf("%w at hop %d: unknown client role", ErrHybridEvidence, i+1)
		}
		if len(transport.ID) > 63 || !contextID.MatchString(transport.ID) || seen[transport.ID] || transport != evidence[i].Transport {
			return nil, fmt.Errorf("%w at hop %d: declaration mismatch", ErrHybridEvidence, i+1)
		}
		seen[transport.ID] = true
		hop, err := assessHybridHop(evidence[i])
		if err != nil {
			return nil, fmt.Errorf("%w at hop %d", err, i+1)
		}
		switch mode {
		case HybridPreferKEX:
			if hop.KEX == KEXClassical {
				hop.KEX = KEXClassicalFallback
			} else if hop.KEX != KEXHybrid {
				refusal = ErrHybridKEXPolicy
			}
		case HybridRequireKEX:
			if hop.KEX != KEXHybrid || !hop.ServerEffectiveHybridOnly {
				refusal = ErrHybridKEXPolicy
			}
		}
		results[i] = hop
	}
	return results, refusal
}

// AssessHybridSSHWithServerConfig additionally requires a daemon effective
// configuration dump for each transport ID. A disagreement invalidates the
// entire route, including any diagnostics from a refused policy. The caller
// remains responsible for the origin, context and freshness of each dump.
func AssessHybridSSHWithServerConfig(mode HybridMode, route []HybridTransport, evidence []HybridHopEvidence, dumps map[string][]byte) ([]HybridHopReview, error) {
	results, err := AssessHybridSSH(mode, route, evidence)
	if mode == HybridDisabled || errors.Is(err, ErrHybridEvidence) {
		return results, err
	}
	if len(dumps) != len(route) {
		return nil, ErrHybridEvidence
	}
	for i, transport := range route {
		if !matchesHybridEndpointConfig(dumps[transport.ID], netip.AddrPort{}, evidence[i], "", "", nil) {
			return nil, fmt.Errorf("%w at hop %d: inconsistent effective server configuration", ErrHybridEvidence, i+1)
		}
	}
	return results, err
}

// Only compare observed signatures with explicit effective restrictions.
// Older dumps can omit these rows. An allowed name alone proves neither
// authentication nor support for a signature or certificate format.
func matchesHybridAuthentication(values sshEffective, hop HybridHopEvidence) bool {
	fresh := hop.Fresh
	if fresh == nil {
		return true
	}
	allows := func(rows []string, method string) bool {
		if method == "" || len(rows) == 0 {
			return true
		}
		if len(rows) != 1 {
			return false
		}
		seen := make(map[string]bool)
		for name := range strings.SplitSeq(rows[0], ",") {
			if name == "" || seen[name] || strings.ContainsAny(name, " \t\r*?!") || name[0] == '+' || name[0] == '-' || name[0] == '^' {
				return false
			}
			seen[name] = true
		}
		return seen[method]
	}
	if !allows(values["hostkeyalgorithms"], fresh.ServerSignature) {
		return false
	}
	if fresh.ClientSignature == "" {
		return true
	}
	if enabled := values["pubkeyauthentication"]; len(enabled) != 0 && !slices.Equal(enabled, []string{"yes"}) {
		return false
	}
	if !permitsHybridPublicKey(values["authenticationmethods"], hop.Transport.Client) {
		return false
	}
	// The historical name and current name represent one effective setting.
	client, legacy := values["pubkeyacceptedalgorithms"], values["pubkeyacceptedkeytypes"]
	return len(client)+len(legacy) <= 1 && allows(client, fresh.ClientSignature) && allows(legacy, fresh.ClientSignature)
}

// AuthenticationMethods separates alternatives with spaces and required
// factors with commas. The access controller offers exactly one enrolled key.
// Other clients can attest a key used as one factor in a longer sequence.
func permitsHybridPublicKey(rows []string, client HybridClient) bool {
	if len(rows) == 0 || slices.Equal(rows, []string{"any"}) {
		return true
	}
	if len(rows) != 1 {
		return false
	}
	allowed := false
	for sequence := range strings.SplitSeq(rows[0], " ") {
		for method := range strings.SplitSeq(sequence, ",") {
			switch method {
			case "publickey":
				if client != HybridController || sequence == "publickey" {
					allowed = true
				}
			case "password", "keyboard-interactive", "keyboard-interactive:pam", "hostbased", "gssapi-with-mic":
			default:
				return false
			}
		}
	}
	return allowed
}

func matchesHybridEndpointConfig(output []byte, endpoint netip.AddrPort, hop HybridHopEvidence, user, jumpTarget string, groups *HybridGroupObservation) bool {
	if !bytes.HasSuffix(output, []byte("\n")) ||
		(!bytes.HasPrefix(output, []byte("port ")) && !bytes.HasPrefix(output, []byte("Port "))) {
		return false
	}
	values, err := parseEffective(output)
	if err != nil || len(values["addressfamily"]) != 1 || len(values["kexalgorithms"]) != 1 ||
		values["kexalgorithms"][0] != strings.Join(hop.Server.Effective, ",") || !matchesHybridAuthentication(values, hop) ||
		(endpoint.IsValid() && (!permitsHybridUser(values, user) || !permitsHybridGroups(values, user, groups) || !permitsHybridKeySource(values))) ||
		(jumpTarget != "" && !permitsHybridForward(values, jumpTarget)) ||
		(endpoint.IsValid() && jumpTarget == "" && !permitsHybridChallenge(values)) {
		return false
	}
	switch values["addressfamily"][0] {
	case "any", "inet", "inet6":
	default:
		return false
	}
	family := values["addressfamily"][0]
	if endpoint.IsValid() && ((family == "inet" && !endpoint.Addr().Is4()) || (family == "inet6" && !endpoint.Addr().Is6())) {
		return false
	}
	matches := 0
	if endpoint.IsValid() && len(values["listenaddress"]) != 0 {
		// Explicit listeners can override Port. Require one matching address
		// or a wildcard of the same family. Never infer dual-stack access.
		listeners, err := sshExpectedEndpoints(values)
		if err != nil || endpoint.Addr().IsLinkLocalUnicast() {
			return false
		}
		for _, listener := range listeners {
			wildcard := listener.Addr().IsUnspecified() && listener.Addr().Is4() == endpoint.Addr().Is4()
			if listener.Port() == endpoint.Port() && (listener.Addr() == endpoint.Addr() || wildcard) {
				matches++
			}
		}
		return matches == 1
	}
	// Older evidence can omit all listener rows.
	for _, port := range values["port"] {
		value, err := canonicalSSHPort(port)
		if err != nil {
			return false
		}
		if value == endpoint.Port() {
			matches++
		}
	}
	return !endpoint.IsValid() || matches == 1
}

func assessHybridHop(hop HybridHopEvidence) (HybridHopReview, error) {
	if !validHybridKEXLists(hop.Client) {
		return HybridHopReview{}, fmt.Errorf("%w: inconsistent or unsupported client KEX lists", ErrHybridEvidence)
	}
	if !validHybridKEXLists(hop.Server) {
		return HybridHopReview{}, fmt.Errorf("%w: inconsistent or unsupported server KEX lists", ErrHybridEvidence)
	}
	review := HybridHopReview{
		KEX:                       KEXNoCommon,
		ServerEffectiveHybridOnly: true,
		ServerAuthentication:      HybridAuthUnavailable,
		ClientAuthentication:      HybridAuthUnavailable,
	}
	for _, name := range hop.Server.Effective {
		if !isHybridKEX(name) {
			review.ServerEffectiveHybridOnly = false
		}
	}

	// Check the first mutually offered method in client order. A later
	// intersection does not justify a conflicting negotiation record.
	var first string
	for _, name := range hop.Client.Offered {
		if slices.Contains(hop.Server.Offered, name) {
			if first == "" {
				first = name
				review.KEX = KEXOfferedOnly
			}
			review.CommonHybridOffer = review.CommonHybridOffer || isHybridKEX(name)
		}
	}
	if hop.Fresh == nil {
		return review, nil
	}
	if first == "" || hop.Fresh.KEX != first {
		return HybridHopReview{}, fmt.Errorf("%w: negotiation contradicts offers", ErrHybridEvidence)
	}
	review.NegotiatedKEX = first
	review.KEX = KEXClassical
	if isHybridKEX(first) {
		review.KEX = KEXHybrid
	}
	review.ServerAuthentication = hybridSignature(hop.Fresh.ServerSignature)
	review.ClientAuthentication = hybridSignature(hop.Fresh.ClientSignature)
	return review, nil
}

func isHybridKEX(name string) bool {
	return name == "mlkem768x25519-sha256" || name == "sntrup761x25519-sha512"
}

func validHybridKEXLists(lists HybridKEXLists) bool {
	// Refuse incomplete, reordered or substituted offers. The caller must
	// supply resolved lists for this context, never a configuration pattern.
	if len(lists.Installed) == 0 || len(lists.Installed) > 32 ||
		len(lists.Effective) == 0 || len(lists.Effective) > len(lists.Installed) {
		return false
	}
	for i, name := range lists.Installed {
		if slices.Contains(lists.Installed[:i], name) {
			return false
		}
		switch name {
		case "curve25519-sha256", "curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
			"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
			"diffie-hellman-group-exchange-sha256":
		default:
			if !isHybridKEX(name) {
				return false
			}
		}
	}
	for i, name := range lists.Effective {
		if !slices.Contains(lists.Installed, name) || slices.Contains(lists.Effective[:i], name) {
			return false
		}
	}
	return slices.Equal(lists.Effective, lists.Offered)
}

func hybridSignature(name string) HybridAuthentication {
	switch name {
	case "":
		return HybridAuthUnavailable
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		return HybridAuthClassical
	default:
		return HybridAuthUnqualified
	}
}
