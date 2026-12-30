package cloudflare

import (
	"errors"
	"io"
	"strings"
	"syswarden-core/config"
	"testing"
	"testing/iotest"
)

const sample = `{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}` + "\n"

func selected() config.CloudflareConfig {
	return config.CloudflareConfig{Enabled: true, Mode: "observe", Zone: "example.org", Hostname: "shop.example.org"}
}

func TestCloudflareProjectionRequiresExactFieldsAndScope(t *testing.T) {
	refuse := func(input io.Reader, scope config.CloudflareConfig) {
		t.Helper()
		got, err := Read(input, scope)
		if !errors.Is(err, errInput) || got.digest != "" || len(got.rows) != 0 {
			t.Fatal("partial or ambiguous input produced observations")
		}
	}
	scope := selected()
	refuse(nil, scope)
	refuse(strings.NewReader(sample), config.CloudflareConfig{})
	refuse(io.MultiReader(strings.NewReader(sample), iotest.ErrReader(io.ErrUnexpectedEOF)), scope)
	for _, raw := range []string{"", sample[:len(sample)-1], sample + "\n", strings.Repeat(sample, maxLines+1), strings.Repeat(" ", maxRecord) + sample,
		strings.Repeat(strings.Repeat(" ", 1024)+sample, 65), sample + strings.TrimSpace(sample) + "{}\n"} {
		refuse(strings.NewReader(raw), scope)
	}
	for _, pair := range [][2]string{
		{`"Action":`, `"Action":"block","Action":`}, {`"Action":`, `"\u0041ction":"block","Action":`},
		{`"ClientIP"`, `"clientIP"`}, {`"Action":`, `"Query":"ignored","Action":`},
		{`"Action":"block",`, ""}, {`"Action":"block"`, `"Action":null`},
		{"block", "unknown"}, {"example.org", "other.example.org"}, {"shop.example.org", "shop.example.org.evil"},
		{"192.0.2.1", "192.0.2.1/32"}, {"192.0.2.1", "::ffff:192.0.2.1"}, {"192.0.2.1", "fe80::1%net"},
		{"0123456789abcdef", "123"}, {"demo", "invalid id"}, {"firewallmanaged", "unrelated"},
		{"13:00:00Z", "13:00:00.99Z"}, {"13:00:00Z", "13:00:00+00:00"},
		{`"MatchIndex":0`, `"MatchIndex":0,"MatchIndex":0`}, {`"MatchIndex":0`, `"MatchIndex":null`},
		{`"MatchIndex":0`, `"MatchIndex":1.5`}, {`"MatchIndex":0`, `"MatchIndex":"0"`}, {`"MatchIndex":0`, `"MatchIndex":65536`},
	} {
		refuse(strings.NewReader(sample+strings.Replace(sample, pair[0], pair[1], 1)), scope)
	}
	refuse(strings.NewReader(sample+strings.Replace(sample, "block", "allow", 1)), scope)
	line := strings.Repeat(" ", maxBytes/maxLines-len(sample)) + sample
	if len(line)*maxLines != maxBytes {
		t.Fatal("bad fixture length")
	}
	b, err := Read(iotest.OneByteReader(strings.NewReader(strings.Repeat(line, maxLines))), scope)
	if err != nil || b.Summary().Duplicates != maxLines-1 || b.Summary().Unique != 1 {
		t.Fatal("exact capacity refused", err)
	}
	refuse(strings.NewReader(" "+strings.Repeat(line, maxLines)), scope)
}

func TestCloudflareTimelineSeparatesRetriesMatchesAndReturningClients(t *testing.T) {
	later := strings.Replace(sample, "13:00:00", "13:00:02", 1)
	other := strings.Replace(sample, "0123456789abcdef", "123456789abcdef0", 1)
	earlierMatch := strings.Replace(sample, `"MatchIndex":0`, `"MatchIndex":1`, 1)
	ipv6 := strings.Replace(sample, "192.0.2.1", "2001:db8::1", 1)
	reordered := strings.Replace(sample, `"Action":"block","ClientIP":"192.0.2.1"`, `"ClientIP":"192.0.2.1", "Action":"block"`, 1)
	for _, raw := range []string{sample + sample, sample + earlierMatch, sample + later, sample + other, sample + ipv6} {
		b, err := Read(strings.NewReader(raw), selected())
		if err != nil || b.Summary().Repeated != 0 {
			t.Fatal("inferred recurrence from one timestamp, request or shared Ray ID", err)
		}
	}
	challenge := strings.Replace(strings.Replace(other, "demo", "next", 1), "block", "managedchallenge", 1)
	for _, part := range []string{later + sample + other, other + sample + later, sample + other + later} {
		b, err := Read(strings.NewReader(part+reordered+earlierMatch+ipv6+challenge), selected())
		if err != nil {
			t.Fatal(err)
		}
		want := Summary{Schema: "syswarden.cloudflare-observation.v1", Unique: 6, Duplicates: 1, Earlier: 1, Blocks: 4, Clients: 2, Repeated: 1, SharedRays: 2}
		if got := b.Summary(); got != want {
			t.Fatalf("incorrect aggregate: %+v", got)
		}
	}
}
