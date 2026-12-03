//go:build linux

package network

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOriginalSyslogEnvelopeRequiresFreshExactSource(t *testing.T) {
	now := time.Unix(1800000000, 0)
	original := originalSyslogEvent{Schema: originalSyslogSchema, Source: "imjournal", Executable: "/usr/sbin/sshd", UID: "0", PID: "1234", Received: strconv.FormatInt(now.Unix(), 10), Message: "blocked from 8.8.8.8"}
	grants := map[string]uint32{"/usr/sbin/sshd": 0}
	for _, source := range []string{"imjournal", "imuxsock"} {
		event := original
		event.Source = source
		wire, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := decodeOriginalSyslogEvent(wire, grants, now)
		if err != nil || accepted != event {
			t.Fatal(accepted, err)
		}
	}
	for name, change := range map[string]func(*originalSyslogEvent){
		"schema":           func(e *originalSyslogEvent) { e.Schema = "other" },
		"raw-file":         func(e *originalSyslogEvent) { e.Source = "imfile" },
		"network":          func(e *originalSyslogEvent) { e.Source = "imtcp" },
		"executable":       func(e *originalSyslogEvent) { e.Executable = "/usr/bin/logger" },
		"uid":              func(e *originalSyslogEvent) { e.UID = "1000" },
		"noncanonical-uid": func(e *originalSyslogEvent) { e.UID = "00" },
		"no-pid":           func(e *originalSyslogEvent) { e.PID = "0" },
		"negative-pid":     func(e *originalSyslogEvent) { e.PID = "-1" },
		"expired":          func(e *originalSyslogEvent) { e.Received = strconv.FormatInt(now.Add(-31*time.Second).Unix(), 10) },
		"future":           func(e *originalSyslogEvent) { e.Received = strconv.FormatInt(now.Add(3*time.Second).Unix(), 10) },
		"empty":            func(e *originalSyslogEvent) { e.Message = "" },
	} {
		t.Run(name, func(t *testing.T) {
			event := original
			change(&event)
			wire, _ := json.Marshal(event)
			if _, err := decodeOriginalSyslogEvent(wire, grants, now); err == nil {
				t.Fatal("accepted untrusted event")
			}
		})
	}
	wire, _ := json.Marshal(original)
	for _, malformed := range [][]byte{[]byte(original.Message), append(append([]byte{}, wire...), []byte(" {}")...), []byte(strings.Replace(string(wire), `"uid":"0"`, `"uid":"0","uid":"0"`, 1)), []byte(strings.Replace(string(wire), `"uid":"0"`, `"uid":"0","extra":true`, 1)), make([]byte, maxWAAPLogLineBytes+3)} {
		if _, err := decodeOriginalSyslogEvent(malformed, grants, now); err == nil {
			t.Fatal("accepted ambiguous envelope")
		}
	}
	if _, err := decodeOriginalSyslogEvent(wire, nil, now); err == nil {
		t.Fatal("source enrolled itself")
	}
}

func TestOriginalSyslogTransportCannotSelfAssertRelayAuthority(t *testing.T) {
	manager := &recordingHAFirewallManager{}
	server := newUDSPolicyTestServer(t, manager)
	server.trustedSyslogProducers = map[string]uint32{"/usr/sbin/sshd": 0}
	wire, _ := json.Marshal(originalSyslogEvent{Schema: originalSyslogSchema, Source: "imjournal", Executable: "/usr/sbin/sshd", UID: "0", PID: "1234", Received: strconv.FormatInt(time.Now().Unix(), 10), Message: "blocked from 8.8.8.8"})
	if err := server.processAuthenticatedDatagram(wire, nil, 0); err == nil {
		t.Fatal("accepted sender-supplied authority")
	}
	pid := os.Getpid()
	if pid <= 0 || pid > math.MaxInt32 {
		t.Fatal("fixture PID is out of range")
		return
	}
	uid, gid := originalProducerFixtureID(t, os.Getuid()), originalProducerFixtureID(t, os.Getgid())
	credentials := unix.UnixCredentials(&unix.Ucred{Pid: int32(pid), Uid: uid, Gid: gid})
	if custody, err := captureUDSRelay(credentials, 0, []uint32{uid}); err == nil {
		_ = custody.Close()
		t.Fatal("test process impersonated installed relay")
	}
	if len(manager.banned) != 0 {
		t.Fatal("unauthenticated record mutated protection")
	}
	// Rejected input must not reserve the event's deduplication identity.
	server.processLogLine("blocked from 8.8.8.8")
	if len(manager.banned) != 1 {
		t.Fatal("rejected transport input poisoned correlation")
	}
}

func TestManagedSyslogPIDParsingRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{"123", "123\n"} {
		if pid, err := parseManagedSyslogPID([]byte(raw)); err != nil || pid != 123 {
			t.Fatal(pid, err)
		}
	}
	for _, raw := range []string{"", "0", "-1", "+1", "01", "123\n\n", " 123", "123 extra", "2147483648"} {
		if _, err := parseManagedSyslogPID([]byte(raw)); err == nil {
			t.Fatal("accepted", raw)
		}
	}
}

func TestManagedRelayDiagnosticIsBoundedAndDoesNotUseRejectedPayloads(t *testing.T) {
	server := &UDSServer{}
	now := time.Unix(1800000000, 0)
	for _, err := range []error{nil, errors.New("untrusted event contents"), errors.New("unauthorized syslog relay account")} {
		if server.shouldReportRelayFailure(err, now) {
			t.Fatal("untrusted input created a managed-relay diagnostic")
		}
	}
	failure := errors.Join(errManagedSyslogInspection, os.ErrPermission)
	if !server.shouldReportRelayFailure(failure, now) {
		t.Fatal("initial managed process-inspection failure was silent")
	}
	for _, delta := range []time.Duration{-time.Second, 0, time.Second, 59 * time.Second} {
		if server.shouldReportRelayFailure(failure, now.Add(delta)) {
			t.Fatal("repeated refusal bypassed diagnostic rate limit")
		}
	}
	if !server.shouldReportRelayFailure(failure, now.Add(time.Minute)) {
		t.Fatal("persistent managed-relay failure lost its bounded diagnostic")
	}
}
