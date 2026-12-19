package engine

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Each label identifies an ordinary synthetic operation or documentation
// topic. Never use live log lines. These controls cannot establish recall.
var benignTopics = map[string]string{
	"apache-tls":                 "client certificate renewed",
	"apache-scanner":             "site index built",
	"apache-auth":                "authentication successful",
	"apache-nohome":              "home directory ready",
	"apache-overflows":           "response headers sent",
	"auditd":                     "audit configuration loaded",
	"privesc":                    "session closed",
	"cockpit-auth":               "login successful",
	"docker-api":                 "container status read",
	"docker-auth":                "registry login succeeded",
	"dovecot-auth":               "mailbox opened",
	"gitea-auth":                 "session created",
	"gitlab-auth":                "project list read",
	"grafana-login":              "dashboard session opened",
	"haproxy-abuse":              "backend check passed",
	"jenkins-auth":               "signed in",
	"ha-cluster":                 "cluster heartbeat received",
	"syswarden-l4-protect":       "interface link ready",
	"laravel-login":              "profile loaded",
	"modsec":                     "audit log rotated",
	"nextcloud-login":            "file sync complete",
	"nginx-tls":                  "certificate loaded",
	"nginx-scanner":              "sitemap refreshed",
	"odoo":                       "user login succeeded",
	"openvpn-tls":                "peer certificate verified",
	"proxmox-auth":               "console session opened",
	"rabbitmq-auth":              "connection accepted",
	"redis-auth":                 "connection ready",
	"squid-denied":               "cache hit",
	"ssh-auth":                   "Accepted publickey for operator",
	"sso":                        "identity confirmed",
	"telnet":                     "session ended",
	"vaultwarden":                "vault unlocked",
	"wireguard-handshake":        "peer configuration loaded",
	"zabbix-login":               "monitoring session started",
	"drupal-login":               "drupal/account-help",
	"phpmyadmin":                 "database-administration",
	"revshell":                   "shell-history",
	"aibots":                     "bot-policy",
	"badbots":                    "crawler-faq",
	"webshell":                   "web-console",
	"sqli":                       "database-query-guide",
	"secretshunter":              "secret-rotation",
	"ssrf":                       "outbound-link-policy",
	"jndi-ssti":                  "directory-lookup",
	"lfi-advanced":               "file-import",
	"apimapper":                  "api-index",
	"idor-enum":                  "invoice-lookup",
	"cms-wordpress":              "wordpress-editing",
	"cms-joomla":                 "joomla-content",
	"cms-magento":                "magento-catalog",
	"proxy-abuse":                "proxy-settings",
	"prestashop":                 "store-setup",
	"atlassian":                  "issue-board",
	"dolibarr":                   "inventory-list",
	"slowloris":                  "slow-connections",
	"cve-ivanti":                 "gateway-update",
	"cve-confluence":             "wiki-editing",
	"deserialization":            "object-storage",
	"modern-crawlers":            "search-index",
	"advanced-fuzzers":           "input-testing",
	"mitre-t1595-active-scan":    "asset-inventory",
	"mitre-t1059-cmd-exec":       "automation",
	"mitre-t1190-exploit-public": "public-applications",
	"owasp-a03-injection":        "query-parameters",
	"owasp-a03-xss":              "output-encoding",
	"cve-teamcity":               "build-server",
	"cve-citrix-bleed":           "remote-access",
	"cve-moveit":                 "file-transfer",
	"cve-f5-bigip":               "traffic-manager",
	"cloud-ssrf-metadata":        "cloud-inventory",
	"java-ssti-rce":              "java-templates",
	"php-rce-generic":            "php-configuration",
	"generic-auth":               "login-help",
	"syswarden-l7-protect":       "web-filtering",
	"anssi-methods":              "http-methods",
	"anssi-path-traversal":       "path-handling",
	"anssi-sensitive-files":      "private-documents",
}

func TestBundledBenignControls(t *testing.T) {
	const pin = "a624070d8502e0601da051140d8ba2449cbb4432e6ddcbca7678a73e1dace97b"
	raw, err := os.ReadFile("../signatures.json")
	var catalog Config
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin || json.Unmarshal(raw, &catalog) != nil || len(catalog.Rules) != 78 || len(benignTopics) != len(catalog.Rules) {
		t.Fatal("review catalog and benign cases together")
	}
	detector := newProductionTestEngine(t)
	if detector.catalogDigest != pin {
		t.Fatal("different production catalog")
	}
	seen := map[string]bool{}
	corpus := sha256.New()
	for _, rule := range catalog.Rules {
		topic := benignTopics[rule.ID]
		if topic == "" || seen[rule.ID] || strings.ContainsAny(topic, "\n\r\x00") {
			t.Fatal("missing or repeated case", rule.ID)
		}
		seen[rule.ID] = true
		for _, host := range []string{"192.0.2.41", "2001:db8::41"} {
			line := fmt.Sprintf("%s[712]: %s from %s", rule.Service, topic, host)
			if rule.Service == "http" {
				line = fmt.Sprintf("%s - - [01/Jan/2026:00:00:01 +0000] \"GET /help/%s HTTP/1.1\" 200 512", host, topic)
			}
			fmt.Fprintf(corpus, "%s\x00%s\n", rule.ID, line)
			t.Run(rule.ID+"/"+host, func(t *testing.T) {
				if got := detector.Scan(line); got != nil {
					t.Errorf("ordinary input matched rule %s", got.RuleID)
				}
			})
		}
	}
	if got := fmt.Sprintf("%x", corpus.Sum(nil)); got != "b468b4b5b55ce0acd6e41e9a36e8d322617e566a9f503d201191f54d953d3061" {
		t.Fatal("review ordered benign controls", got)
	}
}
