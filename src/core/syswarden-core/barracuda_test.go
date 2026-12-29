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
		err := reviewBarracuda(strings.NewReader(test.input), &output, test.load, test.verify)
		if err == nil || output.Len() != 0 {
			t.Fatal("refusal returned a report")
		}
	}
	const report = `{"schema":"syswarden.barracuda-observation.v1","unique_records":1,"duplicate_deliveries":1,"request_denials":1,"reported_locks":1,"repeated_clients_per_application":0}`
	var output bytes.Buffer
	if err := reviewBarracuda(strings.NewReader(row+row), &output, ok, ok); err != nil || output.String() != report+"\n" {
		t.Fatal("expected a single observation with no customer details")
	}
	if err := reviewBarracuda(strings.NewReader(row), io.MultiWriter(&output, refusedOutput{}), ok, ok); err == nil {
		t.Fatal("output failure accepted")
	}
}

type refusedOutput struct{}

func (refusedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
