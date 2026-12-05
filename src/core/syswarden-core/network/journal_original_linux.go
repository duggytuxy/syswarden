//go:build linux

package network

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// This representation is accepted only from the independently pinned local
// journal reader, never from the datagram socket or a sender-supplied envelope.
type originalJournalEvent struct {
	Sequence   string `json:"__SEQNUM,omitempty"`
	SequenceID string `json:"__SEQNUM_ID,omitempty"`
	Cursor     string `json:"__CURSOR"`
	Realtime   string `json:"__REALTIME_TIMESTAMP"`
	Monotonic  string `json:"__MONOTONIC_TIMESTAMP"`
	Boot       string `json:"_BOOT_ID"`
	Machine    string `json:"_MACHINE_ID"`
	Executable string `json:"_EXE"`
	UID        string `json:"_UID"`
	PID        string `json:"_PID"`
	Transport  string `json:"_TRANSPORT"`
	Message    string `json:"MESSAGE"`
}

func decodeOriginalJournalEvent(raw []byte, grants map[string]uint32, machine, boot string, now time.Time, monotonic time.Duration) (originalJournalEvent, error) {
	var event originalJournalEvent
	if len(raw) == 0 || len(raw) > maxWAAPLogLineBytes+8192 || len(grants) == 0 || !originalJournalID(machine) || !originalJournalID(boot) {
		return event, errors.New("invalid original journal authority or frame")
	}
	if err := rejectHADuplicateJSONKeys(raw); err != nil {
		return event, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		return event, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return event, errors.New("trailing original journal data")
	}
	// Newer native readers emit this metadata pair even with --output-fields.
	// Validate its canonical form without treating it as producer or replay
	// authority. Older readers that omit both fields remain supported.
	if event.Sequence != "" || event.SequenceID != "" {
		sequence, err := strconv.ParseUint(event.Sequence, 10, 64)
		if err != nil || sequence == 0 || strconv.FormatUint(sequence, 10) != event.Sequence || !originalJournalID(event.SequenceID) {
			return event, errors.New("invalid native journal sequence metadata")
		}
	}
	if event.Boot != boot || event.Machine != machine || len(event.Cursor) == 0 || len(event.Cursor) > 512 || len(event.Message) == 0 || len(event.Message) > maxWAAPLogLineBytes {
		return event, errors.New("journal identity or content is absent or excessive")
	}
	for _, c := range event.Cursor {
		if c < 33 || c > 126 {
			return event, errors.New("invalid journal cursor")
		}
	}
	// Inherited stdout/stderr streams retain their opener's credentials, so
	// they cannot establish the executable that wrote an individual message.
	if event.Transport != "journal" && event.Transport != "syslog" {
		return event, errors.New("unsupported original journal transport")
	}
	expected, ok := grants[event.Executable]
	uid, e1 := strconv.ParseUint(event.UID, 10, 32)
	pid, e2 := strconv.ParseUint(event.PID, 10, 31)
	real, e3 := strconv.ParseInt(event.Realtime, 10, 64)
	mono, e4 := strconv.ParseInt(event.Monotonic, 10, 64)
	if !ok || e1 != nil || e2 != nil || e3 != nil || e4 != nil || uid != uint64(expected) || pid == 0 || real <= 0 || mono <= 0 || strconv.FormatUint(uid, 10) != event.UID || strconv.FormatUint(pid, 10) != event.PID || strconv.FormatInt(real, 10) != event.Realtime || strconv.FormatInt(mono, 10) != event.Monotonic {
		return event, errors.New("journal original executable and account are not authorized")
	}
	realAge := now.UnixMicro() - real
	monoNow := monotonic.Microseconds()
	// Subtract only positive bounded values; no duration multiplication can
	// overflow when decoding adversarial timestamp text.
	if monoNow <= 0 || realAge < -2_000_000 || realAge > maximumSyslogEventAge.Microseconds() || mono > monoNow+2_000_000 || monoNow-mono > maximumSyslogEventAge.Microseconds() {
		return event, errors.New("journal original event is not fresh in this boot")
	}
	return event, nil
}

func originalJournalID(value string) bool {
	return len(value) == 32 && strings.Trim(value, "0123456789abcdef") == ""
}

// Cursor retention outlives the freshness interval, including the allowed
// future skew. Rotation or a reader restart cannot replay an accepted event.
// Exhaustion refuses new input instead of evicting a still-live identity.
type originalJournalWindow map[string]time.Time

func (window originalJournalWindow) accept(cursor string, now time.Time) bool {
	for key, until := range window {
		if !now.Before(until) {
			delete(window, key)
		}
	}
	if _, seen := window[cursor]; seen || len(window) >= 4096 {
		return false
	}
	window[cursor] = now.Add(maximumSyslogEventAge + 4*time.Second)
	return true
}
