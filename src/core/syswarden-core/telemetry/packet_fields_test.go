package telemetry

import (
	"testing"
	"time"
)

func TestKernelPacketAttributionIsBoundToOneProducer(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	strikes := newKernelStrikeTracker()
	seen := []string{}
	record := func(ip, rule, _ string, e RuleEvidence) {
		seen = append(seen, rule+" "+ip+" "+e.ObservationDisposition)
	}
	for _, line := range []string{
		"tag=[SYSWARDEN-HONEYPORT] SRC=192.0.2.1",
		"[CATCH-ALL] [SYSWARDEN-HONEYPORT] SRC=192.0.2.1",
		"[SYSWARDEN-ARP-FLOOD] SRC=192.0.2.1 [CATCH-ALL]",
		"[SYSWARDEN-HONEYPORT] SRC=192.0.2.1 [SYSWARDEN-HONEYPORT]",
		"[SYSWARDEN-HONEYPORT] SRC=192.0.2.1 SRC=192.0.2.2",
		"SRC=192.0.2.1 [SYSWARDEN-HONEYPORT] PROTO=TCP",
	} {
		processKernelDropLine(line, start, strikes, record, record, func(string) bool { t.Fatal("ambiguous address reached whitelist"); return false })
	}
	if len(seen) != 0 || len(strikes.observations) != 0 {
		t.Fatal("ambiguous packet changed state", seen)
	}
	for _, tc := range []struct{ line, want string }{
		{"[SYSWARDEN-HONEYPORT] SRC=192.0.2.2", "L3-HONEYPORT-SCAN 192.0.2.2 packet-source-unverified"},
		{"[SYSWARDEN-ARP-FLOOD] SRC=192.0.2.3", "L2-ARP-FLOOD 192.0.2.3 kernel-packet-dropped"},
		{"[SYSWARDEN-ARP-FLOOD] MAC=00:11:22:33:44:55", "L2-ARP-FLOOD 00:11:22:33:44:55 kernel-packet-dropped"},
	} {
		seen = nil
		processKernelDropLine("SRC=192.0.2.1 MAC=other "+tc.line, start, strikes, record, record, func(string) bool { return false })
		if len(seen) != 1 || seen[0] != tc.want {
			t.Fatal("wrong field origin", seen)
		}
	}
}
