package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestBarracudaReviewRequiresApprovalAndEmitsOnlyCounts(t *testing.T) {
	t.Cleanup(viper.Reset)
	const row = "swb1|2026-01-02 14:00:00.001 +0100|WF|private|row-1|192.0.2.1|DENY|Locked|rule-7\n"
	ok := func() error { return nil }
	refuse := func() error { return errors.New("unapproved") }
	for _, test := range []struct {
		load, verify func() error
		enabled      bool
		mode, input  string
	}{
		{refuse, ok, true, "observe", row}, {ok, refuse, true, "observe", row},
		{ok, ok, false, "observe", row}, {ok, ok, true, "enforce", row},
		{ok, ok, true, "observe", row + "partial"},
	} {
		var output bytes.Buffer
		viper.Set("integrations.barracuda.enabled", test.enabled)
		viper.Set("integrations.barracuda.mode", test.mode)
		err := reviewBarracuda(strings.NewReader(test.input), &output, test.load, test.verify, false)
		if err == nil || output.Len() != 0 {
			t.Fatal("refusal returned a report")
		}
	}
	const report = `{"schema":"syswarden.barracuda-observation.v1","unique_records":1,"duplicate_deliveries":1,"request_denials":1,"reported_locks":1,"repeated_clients_per_application":0}`
	var output bytes.Buffer
	if err := reviewBarracuda(strings.NewReader(row+row), &output, ok, ok, false); err != nil || output.String() != report+"\n" {
		t.Fatal("expected a single observation with no customer details")
	}
	if err := reviewBarracuda(strings.NewReader(row), io.MultiWriter(&output, refusedOutput{}), ok, ok, false); err == nil {
		t.Fatal("output failure accepted")
	}
}

type refusedOutput struct{}

func (refusedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestBarracudaCompareRequiresApprovalAndRedactsInput(t *testing.T) {
	t.Cleanup(viper.Reset)
	const row = `swb1|2026-01-02 14:00:00.001 +0100|WF|shop|row-1|192.0.2.1|DENY|Locked|rule-7\n`
	const data = `{"schema":"syswarden.barracuda-exports.v1","account":"test","application":"shop","endpoint":"store","first_received_at":"2026-01-02T13:00:01Z","first":"` + row + `","next_received_at":"2026-01-02T13:01:00Z","next":"` + row + `"}` + "\n"
	const report = `{"schema":"syswarden.barracuda-comparison.v1","first_unique":1,"new_records":0,"duplicate_deliveries":1,"repeated_ids_across_exports":1,"returning_clients_with_new_records":0,"new_request_denials":0,"new_reported_locks":0}` + "\n"
	allow := func() error { return nil }
	refuse := func() error { return errors.New("approval missing") }
	var output bytes.Buffer
	viper.Set("integrations.barracuda.mode", "observe")
	for _, enabled := range []bool{false, true} {
		viper.Set("integrations.barracuda.enabled", enabled)
		verify := allow
		if enabled {
			verify = refuse
		}
		in := strings.NewReader(data)
		if reviewBarracuda(in, &output, allow, verify, true) == nil || output.Len() != 0 || in.Len() != len(data) {
			t.Fatal("read an unauthorized export")
		}
	}
	for _, s := range []string{row, data + "x", strings.Replace(data, "test", "", 1)} {
		if reviewBarracuda(strings.NewReader(s), &output, allow, allow, true) == nil || output.Len() != 0 {
			t.Fatal("accepted malformed comparison")
		}
	}
	if err := reviewBarracuda(strings.NewReader(data), &output, allow, allow, true); err != nil || output.String() != report {
		t.Fatal("unexpected comparison", err)
	}
	if reviewBarracuda(strings.NewReader(data), refusedOutput{}, allow, allow, true) == nil {
		t.Fatal("lost output error")
	}
}
