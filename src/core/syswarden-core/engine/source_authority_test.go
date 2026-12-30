package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func newNoticeEngine(t *testing.T) *Engine {
	t.Helper()
	return newNoticeEngineWithWindow(t, 3, 60)
}

func newNoticeEngineWithWindow(t testing.TB, threshold, seconds int) *Engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "catalog.json")
	const catalog = `{"rules":[{"id":"notice","type":"regex","pattern":"^.*notice from <HOST>","service":"test","action":"track","trusted_host_capture":true}]}`
	if err := os.WriteFile(path, []byte(catalog), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(path, threshold, seconds)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCollectorKeepsAmbiguousTextUnattributed(t *testing.T) {
	e := newNoticeEngine(t)
	for _, address := range []string{"192.0.2.1", "2001:db8::1"} {
		for _, line := range []string{
			"\ufeff" + address + " notice from 192.0.2.3",
			" \t\u00a0" + address + " notice from 192.0.2.3",
			address + "\vGET /status HTTP/1.1 notice from 192.0.2.3",
			address + "\u00a0notice from 192.0.2.3",
			address + " notice from 192.0.2.3\nsecond",
			address + " notice from 192.0.2.3\rsecond",
			"service notice from " + address + "\x00second",
		} {
			for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
				got := e.ScanIngress(source, line+"\r\n")
				if got == nil || got.Payload != line || got.RuleID != "notice" || got.Action != "track" ||
					got.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
					t.Fatal("ambiguous text gained a source, paired or lost its original observation")
				}
			}
		}
		for _, line := range []string{" \t" + address + "\tnotice from 192.0.2.3", "service notice from " + address} {
			got := e.ScanIngress(IngressSourceUDS, line+"\r\n")
			if got == nil || got.Host.String() != address || got.Payload != line ||
				e.ScanIngress(IngressSourceDirect, line) != nil || e.ingressCount != 0 {
				t.Fatal("single-line text lost attribution or pairing")
			}
		}
	}
}

func TestRecordHostRefusesCaptureFallback(t *testing.T) {
	e := newNoticeEngine(t)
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

func TestRecordEndpointReservesSourceAttribution(t *testing.T) {
	e := newNoticeEngine(t)
	for _, endpoint := range []string{
		"192.0.2.1:8443", "[2001:db8::1]:8443", "[::ffff:192.0.2.1]:443",
		"127.0.0.1:123", "[::1]:123", "[2001:db8::1%sw0]:123",
		"192.0.2.1:", "192.0.2.1:unknown", "[2001:db8::1]:65536", "[2001:db8::1]",
	} {
		line := "  " + endpoint + "\tGET /status HTTP/1.1 notice from 192.0.2.3"
		for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
			got := e.ScanIngress(source, line+"\r\n")
			if got == nil || got.RuleID != "notice" || got.Action != "track" || got.Payload != line ||
				got.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
				t.Fatal("endpoint allowed body attribution, pairing or loss of the original observation")
			}
		}
	}
	for _, prefix := range []string{"[service]", "2026-01-02T03:04:05Z", "service:"} {
		if got := e.Scan(prefix + " notice from 192.0.2.3"); got == nil || got.Host != netip.MustParseAddr("192.0.2.3") {
			t.Fatal("ordinary service capture changed")
		}
	}
}

func TestRecordConflictingTrustedCapturesRemainUnattributed(t *testing.T) {
	const first = `{"id":"notice","type":"regex","pattern":"^.*notice from <HOST>","service":"test","action":"track","trusted_host_capture":true}`
	const second = `{"id":"peer","type":"regex","pattern":"^.*peer <HOST>","service":"test","action":"detect","trusted_host_capture":true}`
	for _, rules := range []string{first + "," + second, second + "," + first} {
		path := filepath.Join(t.TempDir(), "catalog.json")
		if err := os.WriteFile(path, []byte(`{"rules":[`+rules+`]}`), 0600); err != nil {
			t.Fatal(err)
		}
		e, err := NewEngine(path, 3, 60)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{
			"service notice from 192.0.2.1 peer 192.0.2.2",
			"service notice from 2001:db8::1 peer 2001:db8::2",
			"service notice from 192.0.2.1 peer 2001:db8::2",
		} {
			for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
				got := e.ScanIngress(source, line)
				if got == nil || got.Payload != line || got.RuleID != "notice" || got.Action != "track" ||
					got.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
					t.Fatal("catalog order attributed, paired or lost an ambiguous observation")
				}
			}
		}
		for line, want := range map[string]string{
			"service notice from 192.0.2.1 peer 192.0.2.1":                                 "192.0.2.1",
			"service notice from 2001:0DB8::1 peer 2001:db8::1":                            "2001:db8::1",
			"192.0.2.3 notice from 192.0.2.1 peer 192.0.2.2":                               "192.0.2.3",
			`{"client_ip":"2001:db8::3","message":"notice from 192.0.2.1 peer 192.0.2.2"}`: "2001:db8::3",
		} {
			got := e.Scan(line)
			if got == nil || got.Host != netip.MustParseAddr(want) || got.RuleID != "notice" {
				t.Fatal("equivalent captures or an authoritative record source lost attribution")
			}
		}
	}
}

func TestBundledLoginRejectsAmbiguousJSONSources(t *testing.T) {
	e := newProductionTestEngine(t)
	const message = `"message":"Login failed: test (Remote IP: '192.0.2.3')"`
	for _, fields := range []string{
		`"remoteAddr":"192.0.2.1","RemoteAddr":"192.0.2.2"`,
		`"REMOTEADDR":"192.0.2.2","remoteAddr":"192.0.2.1"`,
		`"remoteAddr":"192.0.2.1","CLIENT_IP":"192.0.2.1"`,
		`"remoteAddr":"2001:db8::1","Remote_IP":null`,
		`"ClientHost":"2001:db8::1","clienthost":"192.0.2.2"`,
		`"ClientAddr":"192.0.2.1","client\u0041ddr":"2001:db8::2"`,
	} {
		line := "{" + fields + "," + message + "}"
		for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
			match := e.ScanIngress(source, line+"\r\n")
			if match == nil || match.RuleID != "nextcloud-login" || match.Service != "nextcloud" ||
				match.Action != "track" || match.Payload != line || match.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
				t.Fatal("ambiguous record lost its detection or acquired a target")
			}
		}
	}
	for _, fields := range []string{
		`"remoteAddr":"192.0.2.1","metadata":{"RemoteAddr":"192.0.2.2"}`,
		`"client_ip":"192.0.2.1","remote_ip":"::ffff:192.0.2.1"`,
		`"remoteAddr":"192.0.2.1","remoteAddrPort":8080`,
	} {
		line := "{" + fields + "," + message + "}"
		match := e.ScanIngress(IngressSourceDirect, line)
		if match == nil || match.Host != netip.MustParseAddr("192.0.2.1") || match.RuleID != "nextcloud-login" ||
			e.ScanIngress(IngressSourceUDS, line) != nil || e.ingressCount != 0 {
			t.Fatal("unambiguous source lost attribution or pairing")
		}
	}
}

func TestMalformedJSONEncodingCannotAuthorizeAnAddress(t *testing.T) {
	e := newNoticeEngine(t)
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		line := `{"client_ip":"` + addr + `","path":"/status","note":"notice from 192.0.2.2","detail":"` + "\xff" + `"}`
		for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
			got := e.ScanIngress(source, line)
			if got == nil || got.Payload != line || got.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
				t.Fatal("invalid JSON encoding was repaired into attribution or lost the original record")
			}
			if _, ok := extractRequestTarget(line); ok {
				t.Fatal("invalid JSON encoding supplied an authoritative request target")
			}
		}
		valid := `{"client_ip":"` + addr + `","path":"/status","detail":"café"}`
		target, ok := extractRequestTarget(valid)
		if !ok || target != "/status" || ExtractIP(valid) != addr {
			t.Fatal("valid non-ASCII metadata changed the address or request target")
		}
	}
}

func TestCollectorRequiresOriginalJSONFraming(t *testing.T) {
	e := newNoticeEngine(t)
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		object := `{"client_ip":"` + addr + `","path":"/status","note":"notice from 192.0.2.3"}`
		for _, padding := range []string{"\u00a0", "\v", "\f", "\ufeff", "\t\ufeff \ufeff"} {
			for _, line := range []string{padding + object, object + padding} {
				for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
					got := e.ScanIngress(source, line+"\r\n")
					if got == nil || got.Payload != line || got.RuleID != "notice" || got.Host.IsValid() ||
						ExtractIP(line) != "" || e.ingressCount != 0 {
						t.Fatal("invalid framing authorized or lost a record")
					}
					if target, ok := extractRequestTarget(line); ok || target != "" {
						t.Fatal("invalid framing supplied a request target")
					}
				}
			}
		}
		line := " \t" + object + "\t "
		target, ok := extractRequestTarget(line)
		got := e.ScanIngress(IngressSourceDirect, line+"\r\n")
		if !ok || target != "/status" || got == nil || got.Host != netip.MustParseAddr(addr) ||
			got.Payload != line || e.ScanIngress(IngressSourceUDS, line) != nil || e.ingressCount != 0 {
			t.Fatal("legal JSON whitespace changed attribution or pairing")
		}
	}
}

func TestCollectorRejectsUnpairedJSONEscapes(t *testing.T) {
	e := newProductionTestEngine(t)
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		prefix := `{"remoteAddr":"` + addr + `","message":"Login failed: test (Remote IP: '192.0.2.3')",`
		for _, suffix := range []string{
			`"note":"\ud800"}`, `"note":"\uDFFF"}`, `"note":{"\udfff":0}}`,
			`"note":["\ud800\ud800"]}`, `"\udfff":"note"}`, `"note":"\`, `"note":"\uD8`,
		} {
			line := prefix + suffix
			for _, source := range []IngressSource{IngressSourceDirect, IngressSourceUDS} {
				got := e.ScanIngress(source, line)
				if got == nil || got.Payload != line || got.RuleID != "nextcloud-login" || got.Action != "track" ||
					got.Host.IsValid() || ExtractIP(line) != "" || e.ingressCount != 0 {
					t.Fatal("lossy JSON acquired an address or lost the login observation")
				}
			}
		}
		for _, value := range []string{`\ud800\uDC00`, `\uDBFF\udfff`, `\\ud800`, `\ufffd`} {
			line := prefix + `"note":"` + value + `"}`
			got := e.ScanIngress(IngressSourceUDS, line)
			if got == nil || got.Host != netip.MustParseAddr(addr) || got.Payload != line ||
				e.ScanIngress(IngressSourceDirect, line) != nil || e.ingressCount != 0 {
				t.Fatal("valid JSON lost attribution or pairing")
			}
		}
	}
}
