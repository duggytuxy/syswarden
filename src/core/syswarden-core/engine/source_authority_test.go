package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordHostRefusesCaptureFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")
	const catalog = `{"rules":[{"id":"notice","type":"regex","pattern":"^.*notice from <HOST>","service":"test","action":"track","trusted_host_capture":true}]}`
	if err := os.WriteFile(path, []byte(catalog), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(path, 3, 60)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`{"client_ip":"192.0.2.1","remote_ip":"192.0.2.2","note":"notice from 192.0.2.3"}`,
		`  {"client_ip":"192.0.2.1","client_ip":"192.0.2.1","note":"notice from 192.0.2.3"}`,
		`{"client_ip":null,"note":"notice from 192.0.2.3"}`,
		`{"note":"notice from 192.0.2.3"}`,
		`{"client_ip":"192.0.2.1","note":"notice from 192.0.2.3"} trailing`,
		`{"client_ip":"2001:db8::1%sw0","note":"notice from 192.0.2.3"}`,
		"127.0.0.1 notice from 192.0.2.3",
		"::ffff:127.0.0.1 notice from 192.0.2.3",
		":: notice from 192.0.2.3",
		"2001:db8::1%sw0 notice from 192.0.2.3",
	} {
		for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
			got := e.ScanIngress(source, line)
			if got == nil || got.RuleID != "notice" || got.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
				t.Fatal("a rejected record source became an attributed or paired observation", line)
			}
		}
	}
	for line, want := range map[string]string{
		"service notice from 192.0.2.3":                              "192.0.2.3",
		"service notice from 2001:db8::3":                            "2001:db8::3",
		"::ffff:192.0.2.1 notice from 192.0.2.3":                     "192.0.2.1",
		`{"client_ip":"2001:db8::1","note":"notice from 192.0.2.3"}`: "2001:db8::1",
	} {
		if got := e.Scan(line); got == nil || got.Host != netip.MustParseAddr(want) || got.Action != "track" {
			t.Fatal("valid record lost its source or action", line)
		}
	}
}
