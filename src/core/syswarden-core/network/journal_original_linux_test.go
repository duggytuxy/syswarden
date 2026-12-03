//go:build linux

package network

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func journalOriginalFixture() (originalJournalEvent, map[string]uint32, time.Time, time.Duration) {
	now := time.Unix(1800000000, 0)
	mono := time.Hour
	event := originalJournalEvent{Cursor: "s=original;i=1", Realtime: strconv.FormatInt(now.UnixMicro(), 10), Monotonic: strconv.FormatInt(mono.Microseconds(), 10), Boot: strings.Repeat("a", 32), Machine: strings.Repeat("b", 32), Executable: "/usr/sbin/sshd", UID: "0", PID: "1234", Transport: "syslog", Message: "blocked from 8.8.8.8"}
	return event, map[string]uint32{"/usr/sbin/sshd": 0}, now, mono
}
func TestOriginalJournalRequiresExactFreshLocalKernelIdentity(t *testing.T) {
	original, grants, now, mono := journalOriginalFixture()
	for _, transport := range []string{"syslog", "journal"} {
		event := original
		event.Transport = transport
		wire, _ := json.Marshal(event)
		got, err := decodeOriginalJournalEvent(wire, grants, original.Machine, original.Boot, now, mono)
		if err != nil || got != event {
			t.Fatal("local trusted journal record refused", err)
		}
	}
	for name, change := range map[string]func(*originalJournalEvent){
		"foreign-machine":     func(e *originalJournalEvent) { e.Machine = strings.Repeat("c", 32) },
		"earlier-boot":        func(e *originalJournalEvent) { e.Boot = strings.Repeat("d", 32) },
		"uid":                 func(e *originalJournalEvent) { e.UID = "1000" },
		"executable":          func(e *originalJournalEvent) { e.Executable = "/usr/bin/logger" },
		"noncanonical":        func(e *originalJournalEvent) { e.UID = "00" },
		"no-pid":              func(e *originalJournalEvent) { e.PID = "0" },
		"bad-pid":             func(e *originalJournalEvent) { e.PID = "2147483648" },
		"untrusted-transport": func(e *originalJournalEvent) { e.Transport = "kernel" },
		"inherited-stream":    func(e *originalJournalEvent) { e.Transport = "stdout" },
		"no-cursor":           func(e *originalJournalEvent) { e.Cursor = "" },
		"cursor-control":      func(e *originalJournalEvent) { e.Cursor = "a\nb" },
		"large-cursor":        func(e *originalJournalEvent) { e.Cursor = strings.Repeat("a", 513) },
		"no-message":          func(e *originalJournalEvent) { e.Message = "" },
		"expired-real": func(e *originalJournalEvent) {
			e.Realtime = strconv.FormatInt(now.Add(-31*time.Second).UnixMicro(), 10)
		},
		"future-real": func(e *originalJournalEvent) { e.Realtime = strconv.FormatInt(now.Add(3*time.Second).UnixMicro(), 10) },
		"expired-monotonic": func(e *originalJournalEvent) {
			e.Monotonic = strconv.FormatInt((mono - 31*time.Second).Microseconds(), 10)
		},
		"future-monotonic": func(e *originalJournalEvent) {
			e.Monotonic = strconv.FormatInt((mono + 3*time.Second).Microseconds(), 10)
		},
		"huge-monotonic": func(e *originalJournalEvent) { e.Monotonic = "9223372036854775807" },
		"negative-real":  func(e *originalJournalEvent) { e.Realtime = "-9223372036854775808" },
	} {
		t.Run(name, func(t *testing.T) {
			e := original
			change(&e)
			wire, _ := json.Marshal(e)
			if _, err := decodeOriginalJournalEvent(wire, grants, original.Machine, original.Boot, now, mono); err == nil {
				t.Fatal("untrusted journal record accepted")
			}
		})
	}
	wire, _ := json.Marshal(original)
	for _, raw := range [][]byte{
		[]byte(strings.Replace(string(wire), `"_UID":"0"`, `"_UID":"0","_UID":"0"`, 1)),
		[]byte(strings.Replace(string(wire), `"_UID":"0"`, `"_UID":["0","1000"]`, 1)),
		[]byte(strings.Replace(string(wire), `"_UID":"0"`, `"_UID":"0","SYSLOG_PID":"1234"`, 1)),
		append(append([]byte{}, wire...), []byte(" {}")...),
		make([]byte, maxWAAPLogLineBytes+8193),
	} {
		if _, err := decodeOriginalJournalEvent(raw, grants, original.Machine, original.Boot, now, mono); err == nil {
			t.Fatal("ambiguous frame accepted")
		}
	}
	if _, err := decodeOriginalJournalEvent(wire, nil, original.Machine, original.Boot, now, mono); err == nil {
		t.Fatal("source enrolled itself")
	}
}
func TestOriginalJournalCursorWindowRefusesReplayAndBoundedExhaustion(t *testing.T) {
	window := originalJournalWindow{}
	now := time.Unix(1800000000, 0)
	if !window.accept("original", now) || window.accept("original", now.Add(30*time.Second)) {
		t.Fatal("duplicate cursor admitted")
	}
	for i := 1; i < 4096; i++ {
		if !window.accept(strconv.Itoa(i), now) {
			t.Fatal("bounded cursor admission failed")
		}
	}
	if window.accept("overflow", now) || window.accept("original", now.Add(33*time.Second)) {
		t.Fatal("live cursor authority was evicted")
	}
	if !window.accept("new", now.Add(35*time.Second)) || len(window) != 1 {
		t.Fatal("expired window did not release bounded space")
	}
}

func TestOriginalJournalOptionalNativeSequencePair(t *testing.T) {
	event, grants, now, mono := journalOriginalFixture()
	for _, sequence := range []string{"1", "588", "18446744073709551615"} {
		selected := event
		selected.Sequence = sequence
		selected.SequenceID = strings.Repeat("c", 32)
		wire, _ := json.Marshal(selected)
		actual, err := decodeOriginalJournalEvent(wire, grants, event.Machine, event.Boot, now, mono)
		if err != nil || actual != selected {
			t.Fatal("valid native sequence pair refused", err)
		}
	}
	for name, change := range map[string]func(*originalJournalEvent){
		"sequence-without-id": func(e *originalJournalEvent) { e.Sequence = "1" },
		"id-without-sequence": func(e *originalJournalEvent) { e.SequenceID = strings.Repeat("c", 32) },
		"zero":                func(e *originalJournalEvent) { e.Sequence = "0"; e.SequenceID = strings.Repeat("c", 32) },
		"negative":            func(e *originalJournalEvent) { e.Sequence = "-1"; e.SequenceID = strings.Repeat("c", 32) },
		"noncanonical":        func(e *originalJournalEvent) { e.Sequence = "01"; e.SequenceID = strings.Repeat("c", 32) },
		"overflow": func(e *originalJournalEvent) {
			e.Sequence = "18446744073709551616"
			e.SequenceID = strings.Repeat("c", 32)
		},
		"invalid-id": func(e *originalJournalEvent) { e.Sequence = "1"; e.SequenceID = strings.Repeat("g", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			selected := event
			change(&selected)
			wire, _ := json.Marshal(selected)
			if _, err := decodeOriginalJournalEvent(wire, grants, event.Machine, event.Boot, now, mono); err == nil {
				t.Fatal("invalid native sequence metadata accepted")
			}
		})
	}
}
