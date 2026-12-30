// Package cloudflare reviews finite Firewall Events samples offline.
// It cannot authenticate a tenant or infer an active IP ban.
package cloudflare

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"time"

	"syswarden-core/config"
)

const (
	maxBytes  = 64 * 1024
	maxLines  = 256
	maxRecord = 2048
)

var (
	errInput    = errors.New("invalid or incomplete Cloudflare observation batch")
	rayPattern  = regexp.MustCompile("^[0-9a-f]{16}$")
	rulePattern = regexp.MustCompile("^[a-zA-Z0-9._:-]{1,128}$")
)

type event struct {
	client            netip.Addr
	at                time.Time
	ray, source, rule string
	index             uint16
}

type record struct {
	event
	action, original string
}

type Batch struct {
	scope      config.CloudflareConfig
	rows       []record
	deliveries int
	digest     string
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Decode one flat object. Reject duplicate keys (including escaped aliases),
// extra fields and non-string values before any event can enter the batch.
func fields(line []byte) (map[string]string, uint16, error) {
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, 0, errInput
	}
	var idx *uint16
	out := make(map[string]string, 8)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil, 0, errInput
		}
		if _, dup := out[name]; dup {
			return nil, 0, errInput
		}
		switch name {
		case "MatchIndex":
			if idx != nil || d.Decode(&idx) != nil || idx == nil {
				return nil, 0, errInput
			}
		case "ClientIP", "Action", "Source", "RuleID", "RayID", "Datetime", "ZoneName", "ClientRequestHost":
			t, err := d.Token()
			value, ok := t.(string)
			if err != nil || !ok || value == "" {
				return nil, 0, errInput
			}
			out[name] = value
		default:
			return nil, 0, errInput
		}
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || idx == nil || len(out) != 8 {
		return nil, 0, errInput
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, 0, errInput
	}
	return out, *idx, nil
}

func parse(line []byte, scope config.CloudflareConfig) (record, error) {
	if len(line) == 0 || len(line) > maxRecord || bytes.IndexByte(line, '\r') >= 0 {
		return record{}, errInput
	}
	row, index, err := fields(line)
	if err != nil || row["ZoneName"] != scope.Zone || row["ClientRequestHost"] != scope.Hostname ||
		!rayPattern.MatchString(row["RayID"]) || !rulePattern.MatchString(row["RuleID"]) {
		return record{}, errInput
	}
	switch row["Source"] {
	case "firewallmanaged", "firewallcustom", "waf", "ratelimit":
	default:
		return record{}, errInput
	}
	switch row["Action"] {
	case "block", "allow", "log", "challenge", "jschallenge", "managedchallenge":
	default:
		return record{}, errInput
	}
	ip, err := netip.ParseAddr(row["ClientIP"])
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != row["ClientIP"] {
		return record{}, errInput
	}
	at, err := time.Parse(time.RFC3339, row["Datetime"])
	if err != nil || at.Year() < 1970 || at.UTC().Format(time.RFC3339) != row["Datetime"] {
		return record{}, errInput
	}
	e := event{client: ip, at: at.UTC(), ray: row["RayID"], source: row["Source"], rule: row["RuleID"], index: index}
	return record{event: e, action: row["Action"], original: digest(line)}, nil
}

// Read accepts only a decompressed, LF-terminated NDJSON projection.
// A Ray ID can occur on distinct matches and even on different requests.
func Read(input io.Reader, scope config.CloudflareConfig) (Batch, error) {
	if input == nil || !scope.ObservationSelected() {
		return Batch{}, errInput
	}
	data, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxBytes || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) > maxLines {
		return Batch{}, errInput
	}
	b := Batch{scope: scope, digest: digest(data)}
	seen := make(map[event]string)
	for line := range bytes.SplitSeq(data[:len(data)-1], []byte{'\n'}) {
		r, err := parse(line, scope)
		if err != nil {
			return Batch{}, errInput
		}
		b.deliveries++
		if prior, ok := seen[r.event]; ok {
			if prior != r.action {
				return Batch{}, errInput
			}
			continue
		}
		seen[r.event] = r.action
		b.rows = append(b.rows, r)
	}
	return b, nil
}
