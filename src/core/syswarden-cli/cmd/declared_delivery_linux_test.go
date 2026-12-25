package cmd

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/firewall"

	"github.com/gdamore/tcell/v2"
)

func TestDeclaredDeliveryKeepsIndependentForwardResult(t *testing.T) {
	raw, err := os.ReadFile("../../../../testdata/contracts/v5-enforcement-declared.json")
	if err != nil {
		t.Fatal(err)
	}
	prev := config.GlobalConfig
	t.Cleanup(func() { config.GlobalConfig = prev })
	start := time.Unix(1_800_000_000, 0)
	var read int
	probe := func(context.Context) (firewall.FirewallStructure, error) {
		read++
		return firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "matched", Forward: "mismatch", Declared: "matched"}, nil
	}
	audit := func(mode string) string {
		config.GlobalConfig = &config.Config{FirewallPolicyMode: mode}
		var out bytes.Buffer
		writeFirewallAudit(t.Context(), &out, probe, func() time.Time { return start })
		return out.String()
	}
	host, declared := audit("host"), audit(config.DeclaredPolicyMode)
	const prefix = "SYSWARDEN_DECLARED_TOPOLOGY "
	if read != 2 || strings.Contains(host, prefix) || strings.Count(declared, prefix) != 1 || !strings.Contains(declared, prefix+string(raw)) {
		t.Fatal("wrong delivery", read, declared)
	}
	for _, line := range strings.Split(host, "\n") {
		if !strings.Contains(declared, line+"\n") {
			t.Fatal("prior output changed", line)
		}
	}
	sample := observeTopology(t.Context(), probe, func() time.Time { return start })
	for _, at := range []time.Time{start.Add(-time.Millisecond), start.Add(topologyAge)} {
		var out bytes.Buffer
		sample.writeDeclaredReceipt(&out, at)
		if !strings.Contains(out.String(), `"generation":0`) || strings.Count(out.String(), `"unknown"`) != 4 {
			t.Fatal("expired observation reused", out.String())
		}
	}
}

func TestAlertHealthTracksDeclaredPolicyIndependently(t *testing.T) {
	v, p := newAlertReview(), newTopologyPanel()
	p.showDeclared = true
	reviewKey(v, tcell.KeyRune, 'h')
	now := time.Unix(1_800_000_000, 0)
	for _, state := range []string{"matched", "mismatch", "unknown", "matched"} {
		r := unknownTopology(now)
		r.Generation, r.Input, r.Ingress, r.forward, r.declared = 1, "matched", "matched", "mismatch", state
		p.deliver(r, now, now)
		v.renderHealth(p, now)
		if !strings.Contains(v.health.GetText(false), "Declared rules: "+state+" | Reachability unverified.") || p.forwardState != "mismatch" {
			t.Fatal("misleading health display", v.health.GetText(false))
		}
		now = now.Add(time.Second)
	}
	// Include the time spent waiting for the scheduled probe to start.
	launch := now.Add(-time.Second)
	r := unknownTopology(now)
	r.Generation, r.Input, r.Ingress, r.forward, r.declared = 1, "matched", "matched", "matched", "matched"
	p.deliver(r, launch, now)
	expires := launch.Add(topologyAge)
	v.renderHealth(p, expires.Add(-time.Nanosecond))
	if !strings.Contains(v.health.GetText(false), "Declared rules: matched") {
		t.Fatal("premature expiry")
	}
	p.render(expires)
	v.renderHealth(p, expires)
	if !strings.Contains(v.health.GetText(false), "Declared rules: stale") {
		t.Fatal("expired display")
	}
	p.showDeclared = false
	v.renderHealth(p, now)
	if strings.Contains(v.health.GetText(false), "Declared rules:") {
		t.Fatal("declared view in discovery mode")
	}
}

type declaredOutput struct {
	buf     bytes.Buffer
	onWrite func()
}

func (w *declaredOutput) Write(b []byte) (int, error) {
	if bytes.HasPrefix(b, []byte("NFT DECLARED (operator-policy):")) {
		w.onWrite()
	}
	return w.buf.Write(b)
}

func TestDeclaredReceiptRechecksDelivery(t *testing.T) {
	prev := config.GlobalConfig
	t.Cleanup(func() { config.GlobalConfig = prev })
	config.GlobalConfig = &config.Config{FirewallPolicyMode: config.DeclaredPolicyMode}
	for _, mode := range []string{"expiry", "cancel", "rollback", "inconsistent"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Unix(1_800_000_000, 0)
			out := &declaredOutput{onWrite: func() {
				switch mode {
				case "expiry":
					now = now.Add(topologyAge)
				case "cancel":
					cancel()
				case "rollback":
					now = now.Add(-time.Nanosecond)
				}
			}}
			writeFirewallAudit(ctx, out, func(context.Context) (firewall.FirewallStructure, error) {
				if mode == "inconsistent" {
					return firewall.FirewallStructure{Generation: 7, Input: "missing", Ingress: "matched", Forward: "missing", Declared: "unknown"}, nil
				}
				return firewall.FirewallStructure{Generation: 7, Input: "matched", Ingress: "matched", Forward: "matched", Declared: "matched"}, nil
			}, func() time.Time { return now })
			_, rest, found := strings.Cut(out.buf.String(), "SYSWARDEN_DECLARED_TOPOLOGY ")
			line, _, _ := strings.Cut(rest, "\n")
			if !found || !strings.Contains(line, `"generation":0`) || strings.Count(line, `"unknown"`) != 4 {
				t.Fatal("disclosed inconsistent or expired declaration", line)
			}
		})
	}
}
