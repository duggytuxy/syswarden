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

func TestAuditCallerDeadlineAtDelivery(t *testing.T) {
	for _, mode := range []string{"deadline", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx := auditDeadline{parent, time.Now().Add(time.Second)}
				ticks, probes := 0, 0
				var out bytes.Buffer
				writeFirewallAudit(ctx, &out, func(context.Context) (firewall.FirewallStructure, error) {
					probes++
					return firewall.FirewallStructure{Generation: 7, Input: "matched", Ingress: "matched", Forward: "matched"}, nil
				}, func() time.Time {
					ticks++
					if ticks == 3 {
						if mode == "cancel" {
							cancel()
						} else {
							time.Sleep(time.Second)
						}
					}
					return time.Now()
				})
				got := out.String()
				if probes != 1 || ticks != 3 || strings.Contains(got, "matched") ||
					!strings.Contains(got, "NFT STRUCTURE: unknown") ||
					!strings.Contains(got, "NFT FORWARD (docker_protect): unknown") ||
					strings.Count(got, `"generation":0`) != 2 {
					t.Fatal("late caller cancellation exposed a match", got)
				}
			})
		})
	}
}
