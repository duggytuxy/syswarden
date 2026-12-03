//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOriginalJournalFramingDropsOversizedAndIncompleteRecords(t *testing.T) {
	for _, length := range []int{maxWAAPLogLineBytes + 8193, 2 * (maxWAAPLogLineBytes + 8192)} {
		raw := "first\n" + strings.Repeat("x", length) + "\nlast\nincomplete"
		var accepted []string
		err := readOriginalJournalFrames(t.Context(), strings.NewReader(raw), func(wire []byte) error { accepted = append(accepted, string(wire)); return nil })
		if !errors.Is(err, io.EOF) || !reflect.DeepEqual(accepted, []string{"first\n", "last\n"}) {
			t.Fatal("oversized or incomplete frame crossed boundary", err, accepted)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := readOriginalJournalFrames(ctx, strings.NewReader("never\n"), func([]byte) error { t.Fatal("canceled source delivered input"); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	stopped := errors.New("native custody lost")
	calls := 0
	if err := readOriginalJournalFrames(t.Context(), strings.NewReader("one\ntwo\n"), func([]byte) error { calls++; return stopped }); !errors.Is(err, stopped) || calls != 1 {
		t.Fatal("lost custody continued", err, calls)
	}
}
func TestOriginalJournalEffectsRequireLiveCustodyAndLateFreshness(t *testing.T) {
	for _, kind := range []string{"valid", "guard-loss", "late-expiry", "clock-failure", "no-guard", "no-window"} {
		t.Run(kind, func(t *testing.T) {
			event, grants, now, mono := journalOriginalFixture()
			wire, _ := json.Marshal(event)
			manager := &recordingHAFirewallManager{}
			server := newUDSPolicyTestServer(t, manager)
			server.trustedSyslogProducers = grants
			window := originalJournalWindow{}
			calls := 0
			stopped := errors.New("observation lost")
			clock := func() (time.Time, time.Duration, error) {
				calls++
				if kind == "clock-failure" {
					return now, mono, stopped
				}
				if kind == "late-expiry" && calls > 1 {
					return now.Add(31 * time.Second), mono + 31*time.Second, nil
				}
				return now, mono, nil
			}
			guard := func() error {
				if kind == "guard-loss" {
					return stopped
				}
				return nil
			}
			if kind == "no-guard" {
				guard = nil
			}
			if kind == "no-window" {
				window = nil
			}
			err := server.consumeOriginalJournalFrame(wire, event.Machine, event.Boot, window, guard, clock)
			if kind == "valid" {
				if err != nil || len(manager.banned) != 1 {
					t.Fatal("valid original source refused", err)
				}
				if err := server.consumeOriginalJournalFrame(wire, event.Machine, event.Boot, window, guard, clock); err != nil || len(manager.banned) != 1 {
					t.Fatal("native cursor replay admitted", err)
				}
			} else if len(manager.banned) != 0 || len(window) != 0 {
				t.Fatal("failed observation authorized effects or reserved cursor", err)
			}
		})
	}
}
func TestJournalModeNeverAcceptsAnUnattestedDatagram(t *testing.T) {
	manager := &recordingHAFirewallManager{}
	server := newUDSPolicyTestServer(t, manager)
	server.nativeJournal = true
	event, grants, _, _ := journalOriginalFixture()
	server.trustedSyslogProducers = grants
	wire, _ := json.Marshal(event)
	if err := server.processAuthenticatedDatagram(wire, nil, 0); err == nil || len(manager.banned) != 0 {
		t.Fatal("journal-looking socket input acquired authority")
	}
}
func TestLocalJournalArgumentsHaveNoMutableEnvironmentOrUnboundedReplayInput(t *testing.T) {
	since := time.Date(2026, 11, 1, 14, 0, 1, 123456000, time.UTC)
	got := localJournalArguments(map[string]uint32{"/usr/sbin/sshd": 0, "/usr/bin/selected": 1001}, strings.Repeat("a", 32), strings.Repeat("b", 32), since)
	want := []string{"--follow", "--no-tail", "--since=2026-11-01 14:00:01.123456 UTC", "--no-pager", "--quiet", "--all", "--output=json", "--output-fields=MESSAGE,_EXE,_UID,_PID,_MACHINE_ID,_TRANSPORT", "_MACHINE_ID=" + strings.Repeat("a", 32), "_BOOT_ID=" + strings.Repeat("b", 32), "_EXE=/usr/bin/selected", "_EXE=/usr/sbin/sshd"}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("journal selection escaped fixed local grant boundary", got)
	}
}

func TestOriginalJournalResumeNeverCrossesSessionOrFreshnessBoundary(t *testing.T) {
	started := time.Unix(1_000, 123456000)
	for _, tc := range []struct {
		name      string
		now, want time.Time
	}{
		{"initial", started, started},
		{"reader-gap", started.Add(5 * time.Second), started},
		{"old-session", started.Add(50 * time.Second), started.Add(20 * time.Second)},
		{"clock-backward", started.Add(-time.Second), started},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := originalJournalResumeStart(started, tc.now); !got.Equal(tc.want) {
				t.Fatalf("resume start %v, want %v", got, tc.want)
			}
		})
	}
	server := newUDSPolicyTestServer(t, &recordingHAFirewallManager{})
	if err := server.runOriginalJournal(originalJournalWindow{}, time.Time{}); err == nil {
		t.Fatal("missing session boundary admitted")
	}
	if err := server.runOriginalJournal(nil, started); err == nil {
		t.Fatal("missing replay window admitted")
	}
}
