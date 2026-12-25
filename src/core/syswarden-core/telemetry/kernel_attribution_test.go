package telemetry

import (
	"testing"
	"time"
)

func TestKernelAttributionUsesUniquePacketFields(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	strikes := newKernelStrikeTracker()
	var shadows, detections int
	shadow := func(string, string, string, RuleEvidence) { shadows++ }
	detected := func(ip, rule, _ string, e RuleEvidence) {
		if ip != "192.0.2.1" || rule != "L3-PORTSCAN" || e.ObservationDisposition != "packet-source-unverified" {
			t.Fatalf("unexpected attribution: %q %q %#v", ip, rule, e)
		}
		detections++
	}
	for _, line := range []string{
		"SRC=192.0.2.1 [CATCH-ALL] PROTO=TCP",
		"[CATCH-ALL] OTHERSRC=192.0.2.1",
		"[CATCH-ALL] SRC=192.0.2.1 SRC=192.0.2.2",
		"[CATCH-ALL] SRC= SRC=192.0.2.1",
		"[CATCH-ALL] SRC=192.0.2.1 [CATCH-ALL]",
	} {
		processKernelDropLine(line, start, strikes, shadow, detected, func(string) bool { t.Fatal("ambiguous attribution"); return false })
	}
	if len(strikes.observations) != 0 || shadows+detections != 0 {
		t.Fatal("ambiguous records changed the tracker")
	}
	for i := range 3 {
		line := "SRC=192.0.2.2 [CATCH-ALL] OTHERSRC=192.0.2.3 SRC=192.0.2.1 PROTO=TCP OTHERDPT=62026 DPT=1024"
		processKernelDropLine(line, start.Add(time.Duration(i)*time.Second), strikes, shadow, detected, func(ip string) bool { return ip != "192.0.2.1" })
	}
	if shadows != 2 || detections != 1 {
		t.Fatalf("got %d shadows, %d detections", shadows, detections)
	}
}
