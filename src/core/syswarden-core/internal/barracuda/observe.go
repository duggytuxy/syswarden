// Package barracuda reviews bounded exports from a single upstream account.
// A log is an observation, even when the follow-up field reports a lock.
package barracuda

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	maxBatchBytes = 64 * 1024
	maxRows       = 256
	maxRowBytes   = 1024
)

var (
	errInput     = errors.New("invalid or incomplete Barracuda observation batch")
	errCollision = errors.New("different Barracuda records share an application and log ID")
	token        = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
	stamp        = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,9}) (Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])$`)
)

type observation struct {
	eventID, original, application, action, attack string
	at                                             time.Time
	client                                         netip.Addr
	lockReported                                   bool
}

// Summary deliberately omits addresses, identifiers and free-form text.
// No field asserts that a sender, IP lock or local firewall effect was verified.
type Summary struct {
	Schema          string `json:"schema"`
	Unique          int    `json:"unique_records"`
	Duplicates      int    `json:"duplicate_deliveries"`
	Denials         int    `json:"request_denials"`
	ReportedLocks   int    `json:"reported_locks"`
	RepeatedClients int    `json:"repeated_clients_per_application"`
}

type Batch struct {
	exportSHA256 string
	scope        Scope
	rows         []observation
	duplicates   int
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func logKey(app, id string) string {
	return digest([]byte("barracuda.v1\x00" + app + "\x00" + id))
}

// The receiver strips transport framing before delivering %t and the
// seven other fields. Preserve exact payload bytes for the evidence digest.
func parse(raw []byte) (observation, error) {
	if len(raw) == 0 || len(raw) > maxRowBytes {
		return observation{}, errInput
	}
	fields := strings.SplitN(string(raw), "|", 10)
	if len(fields) != 9 || fields[0] != "swb1" || fields[2] != "WF" ||
		!token.MatchString(fields[3]) || !token.MatchString(fields[4]) || !token.MatchString(fields[8]) {
		return observation{}, errInput
	}
	when := stamp.FindStringSubmatch(fields[1])
	if when == nil || when[2] == "-0000" || when[2] == "-00:00" {
		return observation{}, errInput
	}
	at, err := time.Parse("2006-01-02 15:04:05 Z0700", when[1]+" "+strings.ReplaceAll(when[2], ":", ""))
	if err != nil || at.UTC().Year() < 1970 || at.UTC().Year() > 9999 {
		return observation{}, errInput
	}
	ip, err := netip.ParseAddr(fields[5])
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != fields[5] {
		return observation{}, errInput
	}
	switch fields[6] {
	case "DENY", "WARNING", "LOG":
	default:
		return observation{}, errInput
	}
	switch fields[7] {
	case "NONE", "None", "LOCKED", "Locked":
	default:
		return observation{}, errInput
	}
	return observation{
		eventID:  logKey(fields[3], fields[4]),
		original: digest(raw), application: fields[3], at: at.UTC(), client: ip,
		action: fields[6], lockReported: fields[7] == "LOCKED" || fields[7] == "Locked", attack: fields[8],
	}, nil
}

// Read accepts a finite, LF-terminated export, not a live socket. Read one
// extra byte to distinguish a complete batch from a prefix at the byte cap.
func Read(input io.Reader) (Batch, error) {
	if input == nil {
		return Batch{}, errInput
	}
	data, err := io.ReadAll(io.LimitReader(input, maxBatchBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxBatchBytes || data[len(data)-1] != '\n' ||
		bytes.Count(data, []byte{'\n'}) > maxRows {
		return Batch{}, errInput
	}
	b := Batch{exportSHA256: digest(data)}
	seen := make(map[string]string)
	for raw := range bytes.SplitSeq(data[:len(data)-1], []byte{'\n'}) {
		row, err := parse(raw)
		if err != nil {
			return Batch{}, err
		}
		if previous, found := seen[row.eventID]; found {
			if previous != row.original {
				return Batch{}, errCollision
			}
			b.duplicates++
			continue
		}
		seen[row.eventID] = row.original
		b.rows = append(b.rows, row)
	}
	return b, nil
}

// Repetition is descriptive. It never turns denials into a client ban.
func (b Batch) Summary() Summary {
	s := Summary{Schema: "syswarden.barracuda-observation.v1", Unique: len(b.rows), Duplicates: b.duplicates}
	type subject struct {
		application string
		client      netip.Addr
	}
	counts := make(map[subject]int)
	for _, row := range b.rows {
		if row.action == "DENY" {
			s.Denials++
		}
		if row.lockReported {
			s.ReportedLocks++
		}
		key := subject{row.application, row.client}
		counts[key]++
		if counts[key] == 2 {
			s.RepeatedClients++
		}
	}
	return s
}
