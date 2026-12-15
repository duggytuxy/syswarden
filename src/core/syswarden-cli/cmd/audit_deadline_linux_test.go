//go:build linux

package cmd

import (
	"bytes"
	"context"
	"strings"
	"syswarden-cli/pkg/firewall"
	"testing"
	"testing/synctest"
	"time"
)

// Keep cancellation pending after a shorter caller deadline.
type auditDeadline struct {
	context.Context
	at time.Time
}

func (d auditDeadline) Deadline() (time.Time, bool) { return d.at, true }

func TestAuditCallerDeadline(t *testing.T) {
	for _, tc := range []struct {
		name           string
		until, elapsed time.Duration
		calls          int
	}{
		{"expired before read", 0, 0, 0},
		{"last valid instant", time.Second, time.Second - time.Nanosecond, 1},
		{"caller budget exhausted", time.Second, time.Second, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent := auditDeadline{t.Context(), time.Now().Add(tc.until)}
				var out bytes.Buffer
				calls := 0
				writeFirewallAudit(parent, &out, func(context.Context) (firewall.FirewallStructure, error) {
					calls++
					time.Sleep(tc.elapsed)
					return firewall.FirewallStructure{Generation: 7, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
				}, time.Now)
				if calls != tc.calls {
					t.Fatalf("reads = %d, want %d", calls, tc.calls)
				}
				text := out.String()
				if tc.elapsed < tc.until {
					if !strings.Contains(text, "NFT STRUCTURE: matched") ||
						!strings.Contains(text, "NFT FORWARD (docker_protect): matched") ||
						!strings.Contains(text, `"generation":7`) {
						t.Fatal("timely result suppressed")
					}
				} else if strings.Contains(text, "matched") ||
					!strings.Contains(text, "NFT STRUCTURE: unknown") ||
					!strings.Contains(text, "NFT FORWARD (docker_protect): unknown") ||
					!strings.Contains(text, `"generation":0,"input":"unknown","ingress":"unknown"`) {
					t.Fatal("late sample reached the audit or portable receipt")
				}
			})
		})
	}
}
