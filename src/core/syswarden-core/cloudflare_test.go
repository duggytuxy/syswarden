package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"syswarden-core/config"
	"testing"

	"github.com/spf13/viper"
)

func TestCloudflareReviewRequiresApprovalAndReportsOnlyCounts(t *testing.T) {
	t.Cleanup(viper.Reset)
	const line = `{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}` + "\n"
	const report = `{"schema":"syswarden.cloudflare-observation.v1","unique_records":1,"duplicate_deliveries":1,"nonfinal_matches":0,"final_block_records":1,"blocked_client_addresses":1,"addresses_with_repeat_blocks":0,"ray_ids_with_multiple_records":0}`
	ok := func() error { return nil }
	pin := func() (config.LoadedActivation, error) {
		return config.LoadedActivation{ApprovalSHA256: "approved"}, nil
	}
	reject := func() error { return errors.New("unapproved") }
	viper.Set("integrations.cloudflare.hostname", "shop.example.org")
	viper.Set("integrations.cloudflare.zone", "example.org")
	for _, test := range []struct {
		load, verify func() error
		enabled      bool
		mode         string
	}{{reject, ok, true, "observe"}, {ok, reject, true, "observe"}, {ok, ok, false, "observe"}, {ok, ok, true, "enforce"}} {
		viper.Set("integrations.cloudflare.enabled", test.enabled)
		viper.Set("integrations.cloudflare.mode", test.mode)
		input := strings.NewReader(line)
		var out bytes.Buffer
		if e := reviewCloudflare(input, &out, observationGate{test.load, test.verify, pin}, cloudflareObserve); e == nil || out.Len() != 0 || input.Len() != len(line) {
			t.Fatal("unapproved input consumed")
		}
	}
	viper.Set("integrations.cloudflare.mode", "observe")
	var out bytes.Buffer
	if e := reviewCloudflare(strings.NewReader(line+line), &out, observationGate{ok, ok, pin}, cloudflareObserve); e != nil || out.String() != report+"\n" {
		t.Fatal("redacted review unavailable", e)
	}
	if e := reviewCloudflare(strings.NewReader(line), refusedOutput{}, observationGate{ok, ok, pin}, cloudflareObserve); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal("writer failure ignored")
	}
}

func TestCloudflareReviewRechecksTheEntireApprovalBeforeOutput(t *testing.T) {
	t.Cleanup(viper.Reset)
	const row = `{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}` + "\n"
	for _, command := range []string{cloudflareObserve, cloudflareCompare, cloudflareChains, cloudflareReplay, cloudflareChanges} {
		input := row
		if command != cloudflareObserve {
			input += "\n" + row
		}
		for _, change := range []string{"stable", "load", "withdrawn", "identity", "approval", "scope", "disabled"} {
			t.Run(command+"/"+change, func(t *testing.T) {
				viper.Set("integrations.cloudflare.hostname", "shop.example.org")
				viper.Set("integrations.cloudflare.zone", "example.org")
				viper.Set("integrations.cloudflare.mode", "observe")
				viper.Set("integrations.cloudflare.enabled", true)
				loads := 0
				fail := errors.New("revoked")
				gate := observationGate{
					load: func() error {
						loads++
						if loads == 2 {
							switch change {
							case "scope":
								viper.Set("integrations.cloudflare.hostname", "other.example.org")
							case "disabled":
								viper.Set("integrations.cloudflare.enabled", false)
							case "load":
								return fail
							}
						}
						return nil
					},
					verify: func() error {
						if change == "withdrawn" && loads == 2 {
							return fail
						}
						return nil
					},
					policy: func() (config.LoadedActivation, error) {
						policy := config.LoadedActivation{ApprovalSHA256: "first"}
						if loads == 2 {
							if change == "identity" {
								return config.LoadedActivation{}, fail
							}
							if change == "approval" {
								policy.ApprovalSHA256 = "later"
							}
						}
						return policy, nil
					},
				}
				var out bytes.Buffer
				err := reviewCloudflare(strings.NewReader(input), &out, gate, command)
				if loads != 2 || (err == nil) != (change == "stable") || (out.Len() != 0) != (change == "stable") || strings.Contains(out.String(), "shop.") || strings.Contains(out.String(), "192.0.2.1") {
					t.Fatal("review disclosed data or ignored a changed approval")
				}
			})
		}
	}
}

func TestCloudflareChainReviewUsesOnlyApprovedReports(t *testing.T) {
	t.Cleanup(viper.Reset)
	const row = `{"Action":"block","ClientIP":"192.0.2.1","ClientRequestHost":"shop.example.org","Datetime":"2026-01-02T13:00:00Z","MatchIndex":0,"RayID":"0123456789abcdef","RuleID":"demo","Source":"firewallmanaged","ZoneName":"example.org"}` + "\n"
	const want = `{"schema":"syswarden.cloudflare-chains.v1","unique_records":2,"duplicate_deliveries":0,"groups":1,"ambiguous_index":0,"missing_final":0,"index_gap":0,"final_block":1,"other_final":0,"gaps_resolved_in_second_export":1}` + "\n"
	data := strings.Replace(row, `"MatchIndex":0`, `"MatchIndex":1`, 1) + "\n" + row
	viper.Set("integrations.cloudflare.hostname", "shop.example.org")
	viper.Set("integrations.cloudflare.zone", "example.org")
	viper.Set("integrations.cloudflare.mode", "observe")
	viper.Set("integrations.cloudflare.enabled", true)
	ok := func() error { return nil }
	g := observationGate{ok, ok, func() (config.LoadedActivation, error) {
		return config.LoadedActivation{ApprovalSHA256: "approved"}, nil
	}}
	var out bytes.Buffer
	if err := reviewCloudflare(strings.NewReader(data), &out, g, cloudflareChains); err != nil || out.String() != want {
		t.Fatal("chain counts", err)
	}
	if err := reviewCloudflare(strings.NewReader(data), refusedOutput{}, g, cloudflareChains); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost output error")
	}
	for _, mode := range []string{"enforce", "invalid"} {
		viper.Set("integrations.cloudflare.mode", mode)
		out.Reset()
		in := strings.NewReader(data)
		if reviewCloudflare(in, &out, g, cloudflareChains) == nil || out.Len() != 0 || in.Len() != len(data) {
			t.Fatal("unauthorized report")
		}
	}
}
