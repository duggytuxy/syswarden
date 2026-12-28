package engine

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// These synthetic notices test the matcher and collector contract only.
// A field inside a notice supplies no source authority unless the reviewed
// service expression permits that capture. The HTTP control is just a name.
type serviceNotice struct {
	action, source, text string
}

var serviceNotices = map[string]serviceNotice{
	"ssh-auth":                {"track", "capture", "sshd-session[17]: Invalid user example from HOST"},
	"nextcloud-login":         {"track", "leading", "Login failed: example (Remote IP: 'HOST')"},
	"zabbix-login":            {"track", "capture", "zabbix_server: failed login of user example from HOST"},
	"haproxy-abuse":           {"track", "leading", "haproxy: HOST:40311 status 429"},
	"wireguard-handshake":     {"ban", "capture", "kernel: wireguard: test Handshake for peer 1 (HOST:4311) did not complete"},
	"grafana-login":           {"track", "leading", "grafana: status=401 remote_addr=HOST"},
	"squid-denied":            {"track", "leading", "squid: HOST TCP_DENIED"},
	"dovecot-auth":            {"track", "capture", "dovecot: Aborted login rip=HOST, lip=local"},
	"proxmox-auth":            {"track", "capture", "pvedaemon[17]: authentication failure; rhost=HOST"},
	"openvpn-tls":             {"ban", "capture", "openvpn: HOST:4311 TLS Error: TLS handshake failed"},
	"gitea-auth":              {"track", "capture", "gitea: Failed authentication attempt for example from HOST"},
	"cockpit-auth":            {"track", "capture", "cockpit-ws: cockpit:auth): authentication failure; rhost=HOST"},
	"privesc":                 {"track", "capture", "sudo: pam_unix(sudo:auth): authentication failure; rhost=HOST user=example"},
	"jenkins-auth":            {"track", "capture", "jenkins: Login attempt failed from HOST"},
	"gitlab-auth":             {"track", "capture", "gitlab: Failed Login ip=HOST"},
	"redis-auth":              {"track", "leading", "redis: HOST:4311 Authentication failed"},
	"rabbitmq-auth":           {"track", "capture", "rabbitmq: HTTP access denied: example from HOST"},
	"ha-cluster":              {"ban", "leading", "kernel: [SysWarden-BLOCK] [HA-Cluster] SRC=HOST"},
	"auditd":                  {"ban", "leading", "auditd: type=USER_LOGIN addr=HOST res=failed"},
	"modsec":                  {"ban", "leading", "ModSecurity: Access denied with code 403 [client HOST]"},
	"vaultwarden":             {"track", "capture", "vaultwarden: Invalid password from HOST"},
	"sso":                     {"track", "leading", "sso: msg=\"Authentication failed\" remote_ip=\"HOST\""},
	"telnet":                  {"ban", "leading", "telnetd: connect from HOST"},
	"odoo":                    {"track", "capture", "odoo: Login failed for db: example login: example from HOST"},
	"nginx-tls":               {"ban", "capture", "2026/01/01 00:01:00 [error] SSL_do_handshake() failed while SSL handshaking, client: HOST, server: local"},
	"apache-tls":              {"ban", "leading", "[client HOST] AH00001: certificate verify failed"},
	"apache-scanner":          {"track", "leading", "[client HOST] AH00128: File does not exist"},
	"apache-auth":             {"track", "leading", "[client HOST] AH01618: user example not found"},
	"apache-nohome":           {"ban", "leading", "[client HOST] AH01630: client denied by server configuration"},
	"apache-overflows":        {"ban", "leading", "[client HOST] AH00565: request failed: error reading the headers"},
	"docker-api":              {"ban", "leading", "docker: socket /var/run/docker.sock unavailable"},
	"docker-auth":             {"track", "leading", "docker: Failed to authenticate remote_ip=\"HOST\""},
	"laravel-login":           {"track", "leading", "laravel: Login failed from HOST"},
	"nginx-scanner":           {"track", "none", "GET /status HTTP/1.1 404 source=HOST"},
	"syswarden-l4-protect":    {"track", "leading", "[CATCH-ALL] IN=test SRC=HOST LEN=64 PROTO=TCP SPT=4311 DPT=62026"},
	"mitre-t1595-active-scan": {"detect", "leading", "http: documentation topic CensysInspect"},
}

func TestBundledServiceNoticeEvidence(t *testing.T) {
	const catalog = "a624070d8502e0601da051140d8ba2449cbb4432e6ddcbca7678a73e1dace97b"
	detector := newProductionTestEngine(t)
	policies := bundledPolicies(t, detector)
	if detector.catalogDigest != catalog || len(serviceNotices) != 36 {
		t.Fatal("review the service fixtures and catalog together")
	}
	corpus := sha256.New()
	for _, id := range slices.Sorted(maps.Keys(policies)) {
		p := policies[id]
		fixture, exists := serviceNotices[id]
		if p.service == "http" && id != "mitre-t1595-active-scan" {
			continue
		}
		if !exists || fixture.action != p.action || benignTopics[id] == "" {
			t.Fatal("missing or inconsistent service control", id)
		}
		for _, address := range []string{"192.0.2.41", "2001:db8::ab"} {
			body := strings.ReplaceAll(fixture.text, "HOST", address)
			line := body
			if fixture.source == "leading" {
				line = address + " " + body
			}
			ordinary := fmt.Sprintf("%s %s: %s", address, p.service, benignTopics[id])
			fmt.Fprintf(corpus, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\n", id, fixture.action, fixture.source, body, line, ordinary)
			t.Run(id+"/"+address, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					first, second := IngressSourceUDS, IngressSourceDirect
					for range 2 {
						if detector.ScanIngress(first, ordinary) != nil {
							t.Fatal("ordinary control produced a match")
						}
						if fixture.source != "capture" {
							m := detector.ScanIngress(first, body)
							if m == nil || m.RuleID != id || m.Action != fixture.action || m.Host.IsValid() ||
								!m.ObservedAt.IsZero() || m.ObservationModel != "" {
								t.Fatal("bare service notice lost its detection or acquired a target")
							}
						}
						if fixture.source != "none" {
							checkNoticePair(t, detector, id, line, address, p, first, second)
						}
						first, second = second, first
					}
				})
			})
		}
	}
	// Preserve both raw matches and pin the selected service independently.
	const address = "2001:db8::41"
	body := strings.ReplaceAll(serviceNotices["sso"].text, "HOST", address)
	line := address + " " + body
	fmt.Fprintf(corpus, "sso\x00sso\x00%s\n", line)
	t.Run("sso/IPv6 attribution", func(t *testing.T) {
		if m := detector.Scan(body); m == nil || m.RuleID != "sso" || m.Host.IsValid() {
			t.Fatal("unattributed SSO control changed")
		}
		var overlap []string
		for _, rule := range detector.regexRules {
			if (rule.def.ID == "sso" || rule.def.ID == "redis-auth") && rule.re.MatchString(line) {
				overlap = append(overlap, rule.def.ID)
			}
		}
		if !slices.Equal(overlap, []string{"redis-auth", "sso"}) {
			t.Fatal("overlap no longer exercised")
		}
		for _, first := range []IngressSource{IngressSourceUDS, IngressSourceDirect} {
			second := IngressSourceDirect
			if first == IngressSourceDirect {
				second = IngressSourceUDS
			}
			testEngine := newProductionTestEngine(t)
			m := testEngine.ScanIngress(first, line)
			if m == nil || m.RuleID != "sso" || m.Host != netip.MustParseAddr(address) || m.Action != "track" || m.RiskAttributionRuleID != "" || m.Service != "sso" || testEngine.ScanIngress(second, line) != nil {
				t.Fatal("wrong selection or double-counted observation")
			}
		}
	})
	if got := fmt.Sprintf("%x", corpus.Sum(nil)); got != "b57e3bc3b35e4733754b297154942b3e5bbb23bb032c20ea9a0721845f1c3ed3" {
		t.Fatal("review the ordered service fixture digest", got)
	}
}

func checkNoticePair(t *testing.T, e *Engine, id, line, address string, p bundledPolicy, first, second IngressSource) {
	t.Helper()
	record := func(trigger bool) {
		t.Helper()
		m := e.ScanIngress(first, line+"\r\n")
		if m == nil || m.RuleID != id || m.Host != netip.MustParseAddr(address) || m.Payload != line ||
			m.CatalogDigest != e.catalogDigest || m.RiskAttributionRuleID != "" ||
			m.ObservationModel != IngressCorrelationModel || !m.ObservedAt.Equal(time.Now()) ||
			(bundledPolicy{m.Service, m.Action, m.Threshold, m.Window, m.RiskCategory, m.MetricEligible}) != p {
			t.Fatal("source, policy or observation mismatch")
		}
		if e.ScanIngress(second, line+"\n") != nil {
			t.Fatal("second collector repeated an observation")
		}
		if m.Action == "track" && e.EvaluateThreshold(m.Host.String(), m.RuleID, m.Threshold, m.Window) != trigger {
			t.Fatal("unexpected threshold decision")
		}
	}
	if p.action != "track" {
		record(false)
		return
	}
	record(false)
	time.Sleep(time.Duration(p.seconds+1) * time.Second)
	for i := 1; i < p.count; i++ {
		record(false)
	}
	time.Sleep(time.Duration(p.seconds) * time.Second)
	record(true)
}

func TestIPv6ServiceTiePreservesIndependentEvidence(t *testing.T) {
	e := newProductionTestEngine(t)
	const source = "2001:db8::41"
	notice := strings.ReplaceAll(serviceNotices["sso"].text, "HOST", source)
	for _, tc := range []struct{ line, rule string }{
		{source + " " + notice, "sso"},
		{"  " + source + "\t" + notice, "sso"},
		{source + " redis: 192.0.2.14:4311 Authentication failed " + notice, "redis-auth"},
		{source + " Authentication failed", "redis-auth"},
		{source + " " + strings.ReplaceAll(notice, source, "2001:db8::42"), "redis-auth"},
	} {
		got := e.Scan(tc.line)
		if got == nil || got.RuleID != tc.rule || got.Host != netip.MustParseAddr(source) || got.Payload != tc.line || got.Action != "track" {
			t.Fatalf("expected %s, got %+v", tc.rule, got)
		}
	}
}

func TestIPv6AttributionKeepsPolicyPrecedence(t *testing.T) {
	const source = "2001:db8::41"
	notice := source + " " + strings.ReplaceAll(serviceNotices["sso"].text, "HOST", source)
	for _, tc := range []struct {
		name string
		edit func(*RuleDef)
	}{
		{"threshold", func(d *RuleDef) { d.Threshold++ }},
		{"window", func(d *RuleDef) { d.Window++ }},
		{"impact", func(d *RuleDef) { d.Action = "ban" }},
		{"metric", func(d *RuleDef) { d.MetricEligible = !d.MetricEligible }},
		{"category", func(d *RuleDef) { d.RiskCategory = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newProductionTestEngine(t)
			for i := range e.regexRules {
				if d := &e.regexRules[i].def; d.ID == "redis-auth" {
					tc.edit(d)
				}
			}
			m := e.Scan(notice)
			if m == nil || m.RuleID != "redis-auth" || m.Host != netip.MustParseAddr(source) {
				t.Fatal("superseded independent policy")
			}
		})
	}
}

func TestIPv6AttributionRequiresUniqueHostGroup(t *testing.T) {
	const source = "2001:db8::41"
	line := source + " " + strings.ReplaceAll(serviceNotices["sso"].text, "HOST", source)
	e := newProductionTestEngine(t)
	if m := e.Scan(line); m == nil || m.RuleID != "sso" {
		t.Fatal("missing unique capture control")
	}
	for i := range e.regexRules {
		r := &e.regexRules[i]
		if r.def.ID == "sso" {
			r.re = regexp.MustCompile(r.re.String() + "(?P<host>.*)")
			if !r.re.MatchString(line) {
				t.Fatal("missing ambiguous control")
			}
		}
	}
	if m := e.Scan(line); m == nil || m.RuleID != "redis-auth" || m.Host != netip.MustParseAddr(source) {
		t.Fatal("reordered ambiguous service captures")
	}
}
