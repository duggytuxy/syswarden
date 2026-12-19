//go:build linux && amd64

package sshpolicy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	testMLKEM     = "mlkem768x25519-sha256"
	testSNTRUP    = "sntrup761x25519-sha512"
	testClassical = "curve25519-sha256"
)

func hybridLists(names ...string) HybridKEXLists {
	return HybridKEXLists{slices.Clone(names), slices.Clone(names), slices.Clone(names)}
}

func hybridFixture(transport HybridTransport) HybridHopEvidence {
	return HybridHopEvidence{
		Transport: transport,
		Client:    hybridLists(testMLKEM, testSNTRUP, testClassical),
		Server:    hybridLists(testSNTRUP, testMLKEM),
		Fresh:     &HybridNegotiation{KEX: testMLKEM, ServerSignature: "ssh-ed25519"},
	}
}

func TestHybridModes(t *testing.T) {
	route := []HybridTransport{{"direct", HybridOperator}}
	var disabled HybridMode
	if got, err := AssessHybridSSH(disabled, route, nil); err != nil || got != nil {
		t.Fatalf("zero mode inspected incomplete evidence: %v, %v", got, err)
	}

	for _, tc := range []struct {
		name                                   string
		mode                                   HybridMode
		client, server                         []string
		negotiated                             string
		result                                 HybridKEXResult
		commonHybrid, serverHybridOnly, refuse bool
	}{
		{"observed offers only", HybridObserve, []string{testMLKEM}, []string{testMLKEM}, "", KEXOfferedOnly, true, true, false},
		{"preference needs fresh evidence", HybridPreferKEX, []string{testMLKEM}, []string{testMLKEM}, "", KEXOfferedOnly, true, true, true},
		{"required needs fresh evidence", HybridRequireKEX, []string{testMLKEM}, []string{testMLKEM}, "", KEXOfferedOnly, true, true, true},
		{"observation is neutral", HybridObserve, []string{testClassical}, []string{testClassical}, testClassical, KEXClassical, false, false, false},
		{"legacy client fallback", HybridPreferKEX, []string{testClassical}, []string{testMLKEM, testClassical}, testClassical, KEXClassicalFallback, false, false, false},
		{"client order fallback", HybridPreferKEX, []string{testClassical, testMLKEM}, []string{testMLKEM, testClassical}, testClassical, KEXClassicalFallback, true, false, false},
		{"legacy server refused", HybridRequireKEX, []string{testMLKEM, testClassical}, []string{testClassical}, testClassical, KEXClassical, false, false, true},
		{"no shared hybrid", HybridRequireKEX, []string{testSNTRUP}, []string{testMLKEM}, "", KEXNoCommon, false, true, true},
		{"no compatibility", HybridPreferKEX, []string{testClassical}, []string{testSNTRUP}, "", KEXNoCommon, false, true, true},
		{"observe incompatibility", HybridObserve, []string{testClassical}, []string{testSNTRUP}, "", KEXNoCommon, false, true, false},
		{"hybrid session on mixed server", HybridRequireKEX, []string{testMLKEM}, []string{testMLKEM, testClassical}, testMLKEM, KEXHybrid, true, false, true},
		{"hybrid preference", HybridPreferKEX, []string{testSNTRUP, testClassical}, []string{testClassical, testSNTRUP}, testSNTRUP, KEXHybrid, true, false, false},
		{"hybrid required", HybridRequireKEX, []string{testMLKEM, testSNTRUP}, []string{testSNTRUP, testMLKEM}, testMLKEM, KEXHybrid, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hop := HybridHopEvidence{Transport: route[0], Client: hybridLists(tc.client...), Server: hybridLists(tc.server...)}
			if tc.negotiated != "" {
				hop.Fresh = &HybridNegotiation{KEX: tc.negotiated}
			}
			got, err := AssessHybridSSH(tc.mode, route, []HybridHopEvidence{hop})
			var wantErr error
			if tc.refuse {
				wantErr = ErrHybridKEXPolicy
			}
			want := HybridHopReview{
				KEX:                       tc.result,
				NegotiatedKEX:             tc.negotiated,
				CommonHybridOffer:         tc.commonHybrid,
				ServerEffectiveHybridOnly: tc.serverHybridOnly,
				ServerAuthentication:      HybridAuthUnavailable, ClientAuthentication: HybridAuthUnavailable,
			}
			if !errors.Is(err, wantErr) || len(got) != 1 || got[0] != want {
				t.Fatalf("got %v, %v, want %v, %v", got, err, want, wantErr)
			}
			if !slices.Equal(hop.Client.Offered, tc.client) || !slices.Equal(hop.Server.Offered, tc.server) {
				t.Fatal("review changed offer order")
			}
		})
	}
}

func TestHybridRouteAndSignatures(t *testing.T) {
	route := []HybridTransport{{"first-jump", HybridOperator}, {"second-jump", HybridAutomation}, {"target", HybridController}}
	evidence := []HybridHopEvidence{hybridFixture(route[0]), hybridFixture(route[1]), hybridFixture(route[2])}
	// The installed list is broader than the effective list after restrictions.
	evidence[0].Server.Installed = append(evidence[0].Server.Installed, testClassical)
	evidence[0].Fresh.ClientSignature = "ssh-mldsa44-ed25519"
	evidence[1].Fresh.ServerSignature = "ssh-ed25519-cert-v01@openssh.com"
	evidence[1].Fresh.ClientSignature = "rsa-sha2-512"
	evidence[2].Server = hybridLists(testClassical)
	evidence[2].Fresh.KEX = testClassical
	got, err := AssessHybridSSH(HybridRequireKEX, route, evidence)
	if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 || got[0].KEX != KEXHybrid || !got[0].ServerEffectiveHybridOnly ||
		got[0].ServerAuthentication != HybridAuthClassical || got[0].ClientAuthentication != HybridAuthUnqualified ||
		got[1].ServerAuthentication != HybridAuthUnqualified || got[1].ClientAuthentication != HybridAuthClassical ||
		got[2].KEX != KEXClassical || got[2].ClientAuthentication != HybridAuthUnavailable {
		t.Fatalf("unexpected multi-hop assessment: %v, %v", got, err)
	}
	evidence[2] = hybridFixture(route[2])
	evidence[1].Fresh = nil
	got, err = AssessHybridSSH(HybridRequireKEX, route, evidence)
	if !errors.Is(err, ErrHybridKEXPolicy) || len(got) != 3 || got[1].KEX != KEXOfferedOnly || got[2].KEX != KEXHybrid {
		t.Fatalf("a successful target masked a missing jump observation: %v, %v", got, err)
	}
}

func TestHybridServerConfigPerHop(t *testing.T) {
	route := []HybridTransport{{"jump", HybridAutomation}, {"target", HybridController}}
	evidence := []HybridHopEvidence{hybridFixture(route[0]), hybridFixture(route[1])}
	evidence[1].Server = hybridLists(testMLKEM, testClassical)
	dumps := map[string][]byte{
		"target": []byte("Port 2222\nAddressFamily inet\nKexAlgorithms " + testMLKEM + "," + testClassical + "\n"),
		"jump":   []byte("port 22\nport 2222\naddressfamily any\nkexalgorithms " + testSNTRUP + "," + testMLKEM + "\n"),
	}
	if got, err := AssessHybridSSHWithServerConfig(HybridDisabled, route, nil, nil); err != nil || got != nil {
		t.Fatal("disabled mode inspected missing evidence")
	}
	for _, mode := range []HybridMode{HybridObserve, HybridPreferKEX, HybridRequireKEX} {
		got, err := AssessHybridSSHWithServerConfig(mode, route, evidence, dumps)
		var wantErr error
		if mode == HybridRequireKEX {
			wantErr = ErrHybridKEXPolicy
		}
		if !errors.Is(err, wantErr) || len(got) != 2 || !got[0].ServerEffectiveHybridOnly || got[1].ServerEffectiveHybridOnly {
			t.Fatal("consistent daemon evidence changed the policy assessment", err)
		}
	}
	dumps["jump"], dumps["target"] = dumps["target"], dumps["jump"]
	if got, err := AssessHybridSSHWithServerConfig(HybridRequireKEX, route, evidence, dumps); !errors.Is(err, ErrHybridEvidence) || got != nil {
		t.Fatal("policy refusal masked substituted server evidence")
	}
}

func TestHybridServerConfigRejectsConflicts(t *testing.T) {
	route := []HybridTransport{{"target", HybridOperator}}
	evidence := []HybridHopEvidence{hybridFixture(route[0])}
	const header = "port 22\naddressfamily any\n"
	const kex = "kexalgorithms " + testSNTRUP + "," + testMLKEM + "\n"
	const valid = header + kex
	const private = "private-observation"
	for name, dump := range map[string]string{
		"missing KEX":       header,
		"no header":         kex,
		"duplicate KEX":     valid + kex,
		"duplicate family":  valid + "addressfamily any\n",
		"invalid family":    strings.Replace(valid, "any", private, 1),
		"invalid port":      strings.Replace(valid, "22", "022", 1),
		"truncated":         strings.TrimSuffix(valid, "\n"),
		"mixed spelling":    strings.Replace(valid, "kexalgorithms", "KexAlgorithms", 1),
		"unknown":           strings.Replace(valid, testSNTRUP, private, 1),
		"omitted classical": strings.Replace(valid, testMLKEM, testMLKEM+","+testClassical, 1),
		"reordered":         header + "kexalgorithms " + testMLKEM + "," + testSNTRUP + "\n",
		"oversized":         valid + strings.Repeat("x", MaxBytes),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := AssessHybridSSHWithServerConfig(HybridRequireKEX, route, evidence, map[string][]byte{"target": []byte(dump)})
			if got != nil || !errors.Is(err, ErrHybridEvidence) || strings.Contains(err.Error(), private) {
				t.Fatal("conflicting daemon evidence was accepted or disclosed")
			}
		})
	}
	for _, dumps := range []map[string][]byte{nil, {private: []byte(valid)}, {"target": []byte(valid), private: []byte(valid)}} {
		if got, err := AssessHybridSSHWithServerConfig(HybridObserve, route, evidence, dumps); got != nil || !errors.Is(err, ErrHybridEvidence) {
			t.Fatal("missing or undeclared dump accepted")
		}
	}
}

func TestHybridRejectsInvalidEvidence(t *testing.T) {
	route := []HybridTransport{{"jump", HybridOperator}, {"target", HybridController}}
	const private = "unexpected-private-input"
	for name, damage := range map[string]func(*HybridHopEvidence){
		"wrong role":                       func(h *HybridHopEvidence) { h.Transport.Client = HybridOperator },
		"substituted hop":                  func(h *HybridHopEvidence) { h.Transport.ID = private },
		"unknown installed":                func(h *HybridHopEvidence) { h.Server.Installed = append(h.Server.Installed, private) },
		"unknown suffix":                   func(h *HybridHopEvidence) { h.Client = hybridLists(testMLKEM + "@experimental") },
		"missing capabilities":             func(h *HybridHopEvidence) { h.Client.Installed = nil },
		"missing effective":                func(h *HybridHopEvidence) { h.Server.Effective = nil },
		"missing offer":                    func(h *HybridHopEvidence) { h.Client.Offered = nil },
		"duplicate installed":              func(h *HybridHopEvidence) { h.Server.Installed = append(h.Server.Installed, testMLKEM) },
		"duplicate offer":                  func(h *HybridHopEvidence) { h.Client.Effective[1], h.Client.Offered[1] = testMLKEM, testMLKEM },
		"oversized list":                   func(h *HybridHopEvidence) { h.Client.Installed = make([]string, 33) },
		"unsupported by server":            func(h *HybridHopEvidence) { h.Server.Installed = []string{testSNTRUP, testClassical} },
		"blocked by policy":                func(h *HybridHopEvidence) { h.Client.Effective = []string{testClassical} },
		"reordered offer":                  func(h *HybridHopEvidence) { slices.Reverse(h.Server.Offered) },
		"unexpected negotiated":            func(h *HybridHopEvidence) { h.Fresh.KEX = private },
		"second choice":                    func(h *HybridHopEvidence) { h.Fresh.KEX = testSNTRUP },
		"empty negotiated":                 func(h *HybridHopEvidence) { h.Fresh.KEX = "" },
		"negotiated without common method": func(h *HybridHopEvidence) { h.Client = hybridLists(testClassical) },
	} {
		t.Run(name, func(t *testing.T) {
			evidence := []HybridHopEvidence{hybridFixture(route[0]), hybridFixture(route[1])}
			damage(&evidence[1])
			got, err := AssessHybridSSH(HybridObserve, route, evidence)
			if !errors.Is(err, ErrHybridEvidence) || got != nil || strings.Contains(err.Error(), private) {
				t.Fatalf("invalid input exposed data or partial results: %v, %v", got, err)
			}
		})
	}
}

func TestHybridRejectsInvalidDeclarations(t *testing.T) {
	a := HybridTransport{"a", HybridController}
	b := HybridTransport{"b", HybridAutomation}
	for _, tc := range []struct {
		mode            HybridMode
		route, supplied []HybridTransport
	}{
		{HybridMode(255), []HybridTransport{a}, []HybridTransport{a}},
		{HybridObserve, nil, nil},
		{HybridObserve, []HybridTransport{a, b}, []HybridTransport{a}},
		{HybridObserve, []HybridTransport{a, b}, []HybridTransport{b, a}},
		{HybridObserve, []HybridTransport{a, a}, []HybridTransport{a, a}},
		{HybridObserve, []HybridTransport{{"a", "unknown"}}, []HybridTransport{{"a", "unknown"}}},
		{HybridObserve, []HybridTransport{{"", HybridOperator}}, []HybridTransport{{"", HybridOperator}}},
		{HybridObserve, make([]HybridTransport, MaxAccessContexts+1), make([]HybridTransport, MaxAccessContexts+1)},
	} {
		var evidence []HybridHopEvidence
		for _, transport := range tc.supplied {
			evidence = append(evidence, hybridFixture(transport))
		}
		if got, err := AssessHybridSSH(tc.mode, tc.route, evidence); !errors.Is(err, ErrHybridEvidence) || got != nil {
			t.Fatalf("invalid declaration accepted: %v, %v", got, err)
		}
	}
}
