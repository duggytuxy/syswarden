//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// HybridAccessPins come from independent approval of the exact exchange.
// An empty recovery pin selects activation. Restoration requires its own
// approved recovery and separate controller enrollment.
type HybridAccessPins struct {
	PlanSHA256, RecoverySHA256      string `json:"-"`
	EnrollmentSHA256, RequestSHA256 string `json:"-"`
	ChallengeSHA256, ReceiptSHA256  string `json:"-"`
}

// HybridAccessExchange holds private originals. Do not copy the enrollment
// onto a controller or send any of these inputs to a remote service.
type HybridAccessExchange struct {
	Enrollment, Request, Challenge, Receipt []byte            `json:"-"`
	Hops                                    []HybridAccessHop `json:"-"`
}

// HybridGroupObservation is private, independently authenticated evidence
// from the server for this exact login and session. Complete covers the
// primary and all supplementary groups. A receipt alone supplies no list.
type HybridGroupObservation struct {
	User, SessionSHA256 string   `json:"-"`
	Names               []string `json:"-"`
	Complete            bool     `json:"-"`
}

// HybridAuthorizedKey holds the single effective authorized_keys entry
// independently observed for this session. Keep it private, including any
// options. The signed receipt cannot identify the matching entry itself.
type HybridAuthorizedKey struct {
	User, SessionSHA256 string `json:"-"`
	Entry               []byte `json:"-"`
}

// HybridAccessHop is a separately authenticated observation of the signed
// session. For a forwarded route supply the jump before the destination.
// The receipt commits to session identities, not to the negotiated methods.
type HybridAccessHop struct {
	ContextID, HostKeySHA256 string                     `json:"-"`
	Jump                     bool                       `json:"-"`
	ClientOffer              []string                   `json:"-"`
	Server                   HybridKEXLists             `json:"-"`
	ServerConfig             []byte                     `json:"-"`
	AuthorizedKey            *HybridAuthorizedKey       `json:"-"`
	Groups                   *HybridGroupObservation    `json:"-"`
	Authentication           HybridServerAuthentication `json:"-"`
}

// AssessHybridAccessReceipt is a read-only comparison. The caller must
// establish current authority, revocation status, trusted time and exclusive
// custody of all originals. It consumes no challenge or receipt slot.
func AssessHybridAccessReceipt(mode HybridMode, pins HybridAccessPins, exchange HybridAccessExchange, now time.Time) ([]HybridHopReview, error) {
	if mode == HybridDisabled {
		return nil, nil
	}
	if mode > HybridRequireKEX || len(exchange.Hops) == 0 || len(exchange.Hops) > 2*MaxAccessContexts ||
		len(exchange.Enrollment) == 0 || len(exchange.Enrollment) > maxSSHAccessAuthorityBytes ||
		digestBytes(exchange.Enrollment) != pins.EnrollmentSHA256 {
		return nil, ErrHybridEvidence
	}
	var enrollment sshAccessAuthorityDocument
	var routes []sshAccessRoutePins
	var err error
	parse := parseSSHAccessRequest
	if pins.RecoverySHA256 == "" {
		enrollment, routes, err = decodeSSHAccessAuthority(exchange.Enrollment, pins.PlanSHA256)
	} else {
		enrollment, routes, err = decodeSSHRestoredAccessAuthority(exchange.Enrollment, pins.PlanSHA256, pins.RecoverySHA256)
		parse = func(wire []byte, approved string) (sshAccessRequest, error) {
			request, err := parseSSHRestoredAccessRequest(wire, approved)
			if err != nil || request.Recovery != pins.RecoverySHA256 {
				return sshAccessRequest{}, ErrHybridEvidence
			}
			return request.normalized(), nil
		}
	}
	if err != nil || now.Unix() < enrollment.NotBefore || now.Unix() >= enrollment.ExpiresAt {
		return nil, ErrHybridEvidence
	}
	input, err := copySSHAccessReceiptInput(sshAccessReceiptInput{
		Request: exchange.Request, Challenge: exchange.Challenge, Receipt: exchange.Receipt,
		ApprovedChallenge: pins.ChallengeSHA256, Controller: enrollment.Controller,
	})
	if err != nil || digestBytes(input.Request) != pins.RequestSHA256 || digestBytes(input.Receipt) != pins.ReceiptSHA256 {
		return nil, ErrHybridEvidence
	}
	verified, err := inspectSSHAccessReceipt(input, now, parse)
	if err != nil || verified.request.Plan != pins.PlanSHA256 ||
		!verified.challenge.withinEnrollment(enrollment.Controller, enrollment.NotBefore, enrollment.ExpiresAt) ||
		!enrolledSSHAccessRoutes(verified.request.Routes, routes) {
		return nil, ErrHybridEvidence
	}
	return verified.assessHybridHops(mode, exchange.Hops)
}

// Compare explicit login lists with the enrolled account for this hop.
// Repeated rows extend the list. Never guess a source host or resolve
// patterns from incomplete controller observations.
func permitsHybridUser(values sshEffective, user string) bool {
	if !sshUser.MatchString(user) {
		return false
	}
	return permitsHybridNames(values["denyusers"], values["allowusers"], map[string]bool{user: true})
}

func permitsHybridGroups(values sshEffective, user string, groups *HybridGroupObservation) bool {
	deny, allow := values["denygroups"], values["allowgroups"]
	if groups == nil {
		return len(deny) == 0 && len(allow) == 0
	}
	if groups.User != user || !groups.Complete || len(groups.Names) == 0 || len(groups.Names) > 256 {
		return false
	}
	names := make(map[string]bool, len(groups.Names))
	for _, name := range groups.Names {
		if !sshUser.MatchString(name) || names[name] {
			return false
		}
		names[name] = true
	}
	return permitsHybridNames(deny, allow, names)
}

// Any denied match excludes the account. A positive list must match at
// least one name, even if other rows contain valid unrelated entries.
func permitsHybridNames(deny, allow []string, names map[string]bool) bool {
	allowed := len(allow) == 0
	for index, rows := range [][]string{deny, allow} {
		for _, row := range rows {
			for name := range strings.SplitSeq(row, " ") {
				if name != "*" && !sshUser.MatchString(name) {
					return false
				}
				if name == "*" || names[name] {
					if index == 0 {
						return false
					}
					allowed = true
				}
			}
		}
	}
	return allowed
}

// The enrolled controller presents a plain public key. If the server has
// disabled files, an effective command must still be a possible source.
// Never read a key file or execute a command taken from a daemon dump.
func permitsHybridKeySource(values sshEffective) bool {
	files := values["authorizedkeysfile"]
	command := values["authorizedkeyscommand"]
	if len(files) > 1 || len(command) > 1 {
		return false
	}
	if len(files) == 0 {
		return true
	}
	if files[0] == "none" {
		// With no file source the lookup command is the only declared
		// alternative. Require a single literal execution account. Never
		// infer it from the login or expand a value from the dump.
		accounts := values["authorizedkeyscommanduser"]
		if len(command) != 1 || len(accounts) != 1 || accounts[0] == "none" || !sshUser.MatchString(accounts[0]) {
			return false
		}
		executable, _, _ := strings.Cut(command[0], " ")
		return path.IsAbs(executable) && executable != "/" && path.Clean(executable) == executable &&
			!strings.ContainsAny(executable, "\t\r\n")
	}
	// Review every declared source, even after a plausible first file.
	// Keep home-relative spellings intact. Do not resolve the home directory,
	// expand tokens or infer that any of these files contains the key.
	seen := make(map[string]bool)
	for file := range strings.SplitSeq(files[0], " ") {
		if seen[file] || !hybridKeyFilePath(file) {
			return false
		}
		seen[file] = true
	}
	return true
}

func hybridKeyFilePath(file string) bool {
	if file == "" || file == "." || file == "/" || file == ".." || strings.HasPrefix(file, "../") ||
		strings.EqualFold(file, "none") || path.Clean(file) != file {
		return false
	}
	for i := 0; i < len(file); i++ {
		c := file[i]
		if c == '%' {
			i++
			if i >= len(file) || !strings.ContainsRune("%huU", rune(file[i])) {
				return false
			}
			continue
		}
		if c < '!' || c > '~' || c == '\\' || c == '"' || c == '\'' {
			return false
		}
	}
	return true
}

// The controller opens one session to run its challenge on the destination.
// A forwarding-only jump never needs a command session. Do not infer the
// behavior of administrator wrappers from a matching challenge response.
func permitsHybridChallenge(values sshEffective) bool {
	if rows := values["forcecommand"]; len(rows) != 0 && (len(rows) != 1 || rows[0] != "none") {
		return false
	}
	// The destination challenge reads SSH_CONNECTION from its session.
	// A configured value cannot serve as an independent observation.
	// Accept plain assignments only. Never expand or report their values.
	for _, row := range values["setenv"] {
		for assignment := range strings.SplitSeq(row, " ") {
			name, _, ok := strings.Cut(assignment, "=")
			if !ok || name == "" || name == "SSH_CONNECTION" || strings.ContainsAny(assignment, "\t\r\\\"'") {
				return false
			}
			for i, c := range name {
				if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(i > 0 && c >= '0' && c <= '9') {
					return false
				}
			}
		}
	}
	rows := values["maxsessions"]
	if len(rows) == 0 {
		return true
	}
	if len(rows) != 1 {
		return false
	}
	count, err := strconv.ParseUint(rows[0], 10, 31)
	return err == nil && count != 0 && strconv.FormatUint(count, 10) == rows[0]
}

// A signed route with a jump needs local TCP forwarding to the exact
// numeric destination sent by the controller. Never resolve a name to
// explain an otherwise incompatible PermitOpen restriction.
func permitsHybridForward(values sshEffective, target string) bool {
	if rows := values["disableforwarding"]; len(rows) != 0 && (len(rows) != 1 || rows[0] != "no") {
		return false
	}
	if rows := values["allowtcpforwarding"]; len(rows) != 0 &&
		(len(rows) != 1 || (rows[0] != "yes" && rows[0] != "all" && rows[0] != "local")) {
		return false
	}
	rows := values["permitopen"]
	if len(rows) == 0 || (len(rows) == 1 && rows[0] == "any") {
		return true
	}
	wantHost, wantPort, err := net.SplitHostPort(target)
	if len(rows) != 1 || err != nil {
		return false
	}
	matched := false
	for entry := range strings.SplitSeq(rows[0], " ") {
		host, port, err := net.SplitHostPort(entry)
		if err != nil || net.JoinHostPort(host, port) != entry {
			return false
		}
		if host != "*" {
			address, err := netip.ParseAddr(host)
			if err != nil || address.Zone() != "" || address.String() != host {
				return false
			}
		}
		if port != "*" {
			if _, err := canonicalSSHPort(port); err != nil {
				return false
			}
		}
		if (host == "*" || host == wantHost) && (port == "*" || port == wantPort) {
			matched = true
		}
	}
	return matched
}

// Accept a bounded, canonical subset only. Compare the exact wire key
// and declared type. Never ignore a second entry, a forced command,
// an unresolved condition or an unsupported forwarding restriction.
func (a *HybridAuthorizedKey) permits(pin sshAccessPin, session, jumpTarget string, expiresAt int64) bool {
	if a == nil || a.User != pin.User || a.SessionSHA256 != session || len(a.Entry) == 0 || len(a.Entry) > 32<<10 {
		return false
	}
	line := bytes.TrimSuffix(a.Entry, []byte("\n"))
	if bytes.ContainsAny(line, "\r\n\x00") {
		return false
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	if err != nil || len(rest) != 0 || !bytes.Equal(key.Marshal(), pin.ClientKey) || len(options) > 32 {
		return false
	}
	canonical := string(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(key), []byte("\n")))
	if len(options) > 0 {
		canonical = strings.Join(options, ",") + " " + canonical
	}
	if string(line) != canonical && !bytes.HasPrefix(line, []byte(canonical+" ")) {
		return false
	}
	seen := make(map[string]bool)
	var restricted, matched bool
	for _, option := range options {
		name, value, _ := strings.Cut(option, "=")
		// A bastion key may serve several enrolled destinations. Check
		// every restriction, including entries after the matching one.
		if name == "permitopen" {
			if jumpTarget == "" || seen[option] || len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
				return false
			}
			target := value[1 : len(value)-1]
			endpoint, err := netip.ParseAddrPort(target)
			if err != nil || endpoint.String() != target || endpoint.Port() == 0 || !contextAddress(endpoint.Addr().String()) {
				return false
			}
			seen[option] = true
			restricted = true
			matched = matched || target == jumpTarget
			continue
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		if name == "expiry-time" {
			// A check early in the challenge must not accept a key that
			// expires before the final guard. Never infer server local time.
			const layout = `expiry-time="20060102150405Z"`
			expiry, err := time.Parse(layout, option)
			if err != nil || expiry.Format(layout) != option || expiry.Unix() < expiresAt {
				return false
			}
			continue
		}
		switch option {
		case "no-pty", "no-agent-forwarding", "no-X11-forwarding", "no-user-rc":
		case "restrict", "no-port-forwarding":
			if jumpTarget != "" {
				return false
			}
		default:
			return false
		}
	}
	return !restricted || matched
}

func (v verifiedSSHAccessReceipt) assessHybridHops(mode HybridMode, hops []HybridAccessHop) ([]HybridHopReview, error) {
	// Partial observations must never look like a check of the full route.
	checkKeys := false
	for _, hop := range hops {
		checkKeys = checkKeys || hop.AuthorizedKey != nil
	}
	results := make([]HybridHopReview, 0, len(hops))
	var refusal error
	check := func(id, jumpTarget string, pin sshAccessPin, session string) bool {
		if len(results) >= len(hops) {
			return false
		}
		h := hops[len(results)]
		auth := h.Authentication
		endpoint, err := netip.ParseAddrPort(pin.Address)
		if err != nil || h.ContextID != id || h.Jump != (jumpTarget != "") || auth.SessionSHA256 != session ||
			(h.Groups != nil && h.Groups.SessionSHA256 != session) ||
			(checkKeys && !h.AuthorizedKey.permits(pin, session, jumpTarget, v.challenge.ExpiresAt)) ||
			!matchesHybridKey(pin.HostKey, h.HostKeySHA256, auth.HostKey) || !matchesHybridClientKey(pin.ClientKey, auth) {
			return false
		}
		transport := HybridTransport{ID: id, Client: HybridController}
		evidence := HybridHopEvidence{
			Transport: transport, Client: hybridControllerLists(h.ClientOffer), Server: h.Server,
			Fresh: &HybridNegotiation{KEX: auth.KeyExchange, ServerSignature: auth.HostKey, ClientSignature: auth.ClientSignature},
		}
		reviews, err := AssessHybridSSH(mode, []HybridTransport{transport}, []HybridHopEvidence{evidence})
		if len(reviews) != 1 || (err != nil && !errors.Is(err, ErrHybridKEXPolicy)) ||
			!matchesHybridEndpointConfig(h.ServerConfig, endpoint, evidence, pin.User, jumpTarget, h.Groups) {
			return false
		}
		if err != nil {
			refusal = err
		}
		results = append(results, reviews[0])
		return true
	}
	for i, route := range v.request.Routes {
		observation := v.batch.Observations[i]
		if route.Jump != nil && !check(route.Access.ID, route.Target.Address, *route.Jump, observation.JumpSessionSHA256) {
			return nil, ErrHybridEvidence
		}
		if !check(route.Access.ID, "", route.Target, observation.SessionSHA256) {
			return nil, ErrHybridEvidence
		}
	}
	if len(results) != len(hops) {
		return nil, ErrHybridEvidence
	}
	return results, refusal
}
