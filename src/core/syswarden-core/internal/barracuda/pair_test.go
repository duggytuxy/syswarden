package barracuda

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func pairJSON(t *testing.T, first, next string) string {
	t.Helper()
	p := exportPair{Schema: pairSchema, Account: fixture.Account, Application: fixture.Application, Endpoint: fixture.Endpoint,
		FirstAt: "2026-01-02T13:00:01Z", First: first, NextAt: "2026-01-02T13:00:02Z", Next: next}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func TestBarracudaPairWireContract(t *testing.T) {
	line := strings.Replace(sample, "row-1", "row-2", 1)
	raw := pairJSON(t, sample+sample, sample+sample+line+line)
	p, err := ReadPair(strings.NewReader(raw))
	want := Comparison{Schema: "syswarden.barracuda-comparison.v1", FirstUnique: 1, NewRecords: 1, Duplicates: 4, CrossExport: 1, ReturningClients: 1, NewDenials: 1, NewReportedLocks: 1}
	if err != nil || p.Comparison() != want {
		t.Fatal("two-export accounting", p.Comparison(), err)
	}
	check := func(input io.Reader) {
		t.Helper()
		p, err := ReadPair(input)
		if err == nil || p.Comparison() != (Comparison{}) || strings.Contains(err.Error(), "shop") {
			t.Fatal("invalid review disclosed input or returned a partial comparison")
		}
	}
	check(nil)
	check(io.MultiReader(strings.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF)))
	for _, bad := range []string{"", raw + "\n", raw + raw, raw[:len(raw)-1], strings.Repeat("x", maxPairBytes) + "\n",
		strings.Replace(raw, "exports.v1", "exports.v2", 1), strings.Replace(raw, "account", "ACCOUNT", 1),
		strings.Replace(raw, "{", `{"account":"test-account",`, 1), strings.Replace(raw, "{", `{"enforce":true,`, 1),
		strings.Replace(raw, "13:00:02Z", "13:00:01Z", 1), strings.Replace(raw, "13:00:02Z", "13:00:00Z", 1),
		strings.Replace(raw, "13:00:01Z", "13:00:01+00:00", 1), strings.Replace(raw, "test-account", "", 1),
		pairJSON(t, sample, ""), pairJSON(t, sample, strings.Replace(sample, "shop", "another", 1)),
		pairJSON(t, sample, strings.Replace(sample, "Locked", "None", 1)), pairJSON(t, sample, strings.Repeat(line, maxRows+1)),
	} {
		check(strings.NewReader(bad))
	}
}

func TestBarracudaPairRedeliveryAndRecurrence(t *testing.T) {
	ipv6 := strings.Replace(sample, "192.0.2.1", "2001:db8::1", 1)
	newRecord := strings.NewReplacer("row-1", "row-2", "DENY|Locked", "LOG|None").Replace(ipv6)
	second := strings.Replace(newRecord, "row-2", "row-3", 1)
	b, err := ReadPair(bytes.NewBufferString(pairJSON(t, ipv6, ipv6+newRecord+second)))
	if err != nil {
		t.Fatal(err)
	}
	got := b.Comparison()
	if got.NewRecords != 2 || got.ReturningClients != 1 || got.NewReportedLocks != 0 || got.NewDenials != 0 || got.CrossExport != 1 {
		t.Fatal(got)
	}
	b, err = ReadPair(strings.NewReader(pairJSON(t, ipv6, ipv6+ipv6)))
	if err != nil || b.Comparison().NewRecords != 0 || b.Comparison().Duplicates != 2 || b.Comparison().ReturningClients != 0 {
		t.Fatal("redelivery counted as a new client event")
	}
}
