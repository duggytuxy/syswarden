package main

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"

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
		err := reviewBarracuda(strings.NewReader(test.input), &output, observationGate{test.load, test.verify, barracudaTestPolicy}, barracudaObserve)
		if err == nil || output.Len() != 0 {
			t.Fatal("refusal returned a report")
		}
	}
	const report = `{"schema":"syswarden.barracuda-observation.v1","unique_records":1,"duplicate_deliveries":1,"request_denials":1,"reported_locks":1,"repeated_clients_per_application":0}`
	var output bytes.Buffer
	if err := reviewBarracuda(strings.NewReader(row+row), &output, observationGate{ok, ok, barracudaTestPolicy}, barracudaObserve); err != nil || output.String() != report+"\n" {
		t.Fatal("expected a single observation with no customer details")
	}
	if err := reviewBarracuda(strings.NewReader(row), io.MultiWriter(&output, refusedOutput{}), observationGate{ok, ok, barracudaTestPolicy}, barracudaObserve); err == nil {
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
		if reviewBarracuda(in, &output, observationGate{allow, verify, barracudaTestPolicy}, barracudaCompare) == nil || output.Len() != 0 || in.Len() != len(data) {
			t.Fatal("read an unauthorized export")
		}
	}
	for _, s := range []string{row, data + "x", strings.Replace(data, "test", "", 1)} {
		if reviewBarracuda(strings.NewReader(s), &output, observationGate{allow, allow, barracudaTestPolicy}, barracudaCompare) == nil || output.Len() != 0 {
			t.Fatal("accepted malformed comparison")
		}
	}
	if err := reviewBarracuda(strings.NewReader(data), &output, observationGate{allow, allow, barracudaTestPolicy}, barracudaCompare); err != nil || output.String() != report {
		t.Fatal("unexpected comparison", err)
	}
	if reviewBarracuda(strings.NewReader(data), refusedOutput{}, observationGate{allow, allow, barracudaTestPolicy}, barracudaCompare) == nil {
		t.Fatal("lost output error")
	}
}

func barracudaTestPolicy() (config.LoadedActivation, error) {
	return config.LoadedActivation{ApprovalSHA256: strings.Repeat("a", 64)}, nil
}

func TestBarracudaRechecksApprovalAtOutput(t *testing.T) {
	t.Cleanup(viper.Reset)
	const row = "swb1|2026-01-02 14:00:00.001 +0100|WF|shop|row-1|192.0.2.1|DENY|Locked|rule-7\n"
	pair := `{"schema":"syswarden.barracuda-exports.v1","account":"test","application":"shop","endpoint":"store","first_received_at":"2026-01-02T13:00:01Z","first":"` + row[:len(row)-1] + `\n","next_received_at":"2026-01-02T13:01:00Z","next":"` + row[:len(row)-1] + `\n"}` + "\n"
	ok := func() error { return nil }
	for command, input := range map[string]string{barracudaFrames: strconv.Itoa(len(row)-1) + " " + row[:len(row)-1], barracudaObserve: row, barracudaCompare: pair, barracudaTimeline: pair, barracudaReplay: pair + strings.ReplaceAll(pair, "T13:", "T14:")} {
		for _, change := range []string{"reload", "approval", "disabled", "mode", "policy", "replacement", "stable"} {
			t.Run(command+"/"+change, func(t *testing.T) {
				var output bytes.Buffer
				loads := 0
				gate := observationGate{
					load: func() error {
						loads++
						viper.Set("integrations.barracuda.enabled", loads == 1 || change != "disabled")
						viper.Set("integrations.barracuda.mode", "observe")
						if loads == 2 && change == "reload" {
							return io.ErrUnexpectedEOF
						}
						if loads == 2 && change == "mode" {
							viper.Set("integrations.barracuda.mode", "enforce")
						}
						return nil
					},
					verify: func() error {
						if loads == 2 && change == "approval" {
							return errors.New("withdrawn")
						}
						return nil
					},
					policy: func() (config.LoadedActivation, error) {
						if loads == 2 && change == "policy" {
							return config.LoadedActivation{}, errors.New("missing")
						}
						p, err := barracudaTestPolicy()
						if loads == 2 && change == "replacement" {
							p.ApprovalSHA256 = strings.Repeat("b", 64)
						}
						return p, err
					},
				}
				err := reviewBarracuda(strings.NewReader(input), &output, gate, command)
				if loads != 2 {
					t.Fatal("missing approval check")
				}
				if change != "stable" {
					if err == nil || output.Len() != 0 {
						t.Fatal("released report after change")
					}
				} else if err != nil || output.Len() == 0 || strings.Contains(output.String(), "shop") {
					t.Fatal("missing or unredacted report", err)
				} else if command == barracudaFrames {
					got, err := v5.DecodeBarracudaFrames(output.Bytes())
					if err != nil || got != (v5.BarracudaFrames{Schema: v5.BarracudaFramesSchema, Frames: 1, IPv4: 1, Denials: 1, LockedDenials: 1, Clients: 1}) {
						t.Fatal("incorrect relay report", err)
					}
				} else if command == barracudaReplay {
					got, err := v5.DecodeBarracudaReplay(output.Bytes())
					if err != nil || got != (v5.BarracudaReplay{Schema: v5.BarracudaReplaySchema, Windows: 2, Deliveries: 4, Unique: 1, LocalRepeats: 2, PriorRepeats: 1, Denials: 1, LockReports: 1, Clients: 1}) {
						t.Fatal("incorrect redelivery counts", err)
					}
				} else if command == barracudaTimeline {
					got, err := v5.DecodeBarracudaTimeline(output.Bytes())
					if err != nil || got != (v5.BarracudaTimeline{Schema: v5.BarracudaTimelineSchema, FirstDenials: 1}) {
						t.Fatal("incorrect replay timeline", err)
					}
				}
			})
		}
	}
	in := strings.NewReader(pair)
	g := observationGate{ok, ok, func() (config.LoadedActivation, error) { return config.LoadedActivation{}, errors.New("missing") }}
	if reviewBarracuda(in, io.Discard, g, barracudaTimeline) == nil || in.Len() != len(pair) {
		t.Fatal("unauthorized read")
	}
	g.policy = barracudaTestPolicy
	if !errors.Is(reviewBarracuda(in, refusedOutput{}, g, barracudaTimeline), io.ErrClosedPipe) {
		t.Fatal("missing output error")
	}
}
