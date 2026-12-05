//go:build linux

package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestActivationNFTPreservesInactiveSchemaAndSeparateProductBoundary(t *testing.T) {
	inactive, err := inactiveNativeNFTDigest([]byte(inactiveNativeNFTFixture))
	if err != nil || inactive != "29da61eba3b895813b2cfe58fefaf941b48c36f48307a5376b6cf385d19c8aab" {
		t.Fatalf("retained inactive schema changed: %s %v", inactive, err)
	}
	active, err := nftPreservationDigest([]byte(inactiveNativeNFTFixture), activationNFTPreservation)
	if err != nil || active == inactive {
		t.Fatal("activation evidence reused inactive authority", err)
	}
	for _, source := range []string{"table", "reference", "comment"} {
		t.Run(source, func(t *testing.T) {
			raw := inactiveNativeNFTFixture
			switch source {
			case "table":
				raw = strings.ReplaceAll(raw, "administrator", "syswarden")
			case "reference":
				raw = strings.Replace(raw, `"counter":"hits"`, `"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wg-syswarden"}`, 1)
			case "comment":
				raw = strings.Replace(raw, `"handle":4`, `"comment":"SysWarden legacy","handle":4`, 1)
			}
			if _, err := inactiveNativeNFTDigest([]byte(raw)); err == nil {
				t.Fatal("inactive product absence was weakened")
			}
			if _, err := nftPreservationDigest([]byte(raw), activationNFTPreservation); err != nil {
				t.Fatal("existing product-looking state cannot be observed", err)
			}
		})
	}
}

func TestActivationNFTOnlyNormalizesPacketCountersAndToolMetadata(t *testing.T) {
	original, err := nftPreservationDigest([]byte(inactiveNativeNFTFixture), activationNFTPreservation)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		from, to string
		equal    bool
	}{
		"counter":       {`"packets":1`, `"packets":900`, true},
		"bytes":         {`"bytes":20`, `"bytes":18000`, true},
		"metadata":      {`"version":"test"`, `"version":"other"`, true},
		"policy":        {`"policy":"drop"`, `"policy":"accept"`, false},
		"rule":          {`"accept":null`, `"drop":null`, false},
		"handle":        {`"handle":4`, `"handle":5`, false},
		"table":         {`administrator`, `other`, false},
		"named-counter": {`"counter":"hits"`, `"counter":"other"`, false},
		"priority":      {`"prio":0`, `"prio":-10`, false},
		"hook":          {`"hook":"input"`, `"hook":"forward"`, false},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			observed, err := nftPreservationDigest([]byte(strings.ReplaceAll(inactiveNativeNFTFixture, test.from, test.to)), activationNFTPreservation)
			if err != nil || (observed == original) != test.equal {
				t.Fatalf("kernel change omitted or counters bound: %v", err)
			}
		})
	}
	for _, field := range []string{"elem", "timeout", "expires", "used", "bytes", "rate"} {
		t.Run("state-"+field, func(t *testing.T) {
			// Counters may advance; quota, expiry, membership and rate remain semantic.
			first := `{"nftables":[{"table":{"family":"inet","name":"administrator"}},{"quota":{"family":"inet","table":"administrator","name":"bounded","` + field + `":1}}]}`
			next := strings.Replace(first, `"`+field+`":1`, `"`+field+`":2`, 1)
			a, err := nftPreservationDigest([]byte(first), activationNFTPreservation)
			if err != nil {
				t.Fatal(err)
			}
			b, err := nftPreservationDigest([]byte(next), activationNFTPreservation)
			if err != nil || a == b {
				t.Fatal("stateful quota or element change was discarded", err)
			}
		})
	}
}

func TestActivationNFTRefusesIncompleteMalformedOrAmbiguousState(t *testing.T) {
	for _, raw := range []string{
		"", `{"nftables":[],"nftables":[]}`, `{"nftables":[]} {}`, `{"nftables":null}`,
		`{"nftables":[{"chain":{"family":"inet","table":"other","name":"input"}}]}`,
		`{"nftables":[{"unexpected":{"family":"inet","name":"other"}}]}`,
		strings.ReplaceAll(inactiveNativeNFTFixture, `"family":"inet"`, `"family":"unknown"`),
		strings.Replace(inactiveNativeNFTFixture, `"bytes":20`, `"bytes":-1`, 1),
		strings.Replace(inactiveNativeNFTFixture, `"counter":{"packets":1`, `"counter":{"extra":1,"packets":1`, 1),
		strings.Repeat(" ", 8<<20) + `{"nftables":[]}`,
	} {
		if _, err := nftPreservationDigest([]byte(raw), activationNFTPreservation); err == nil {
			t.Fatal("incomplete ruleset accepted")
		}
	}
	if _, err := nftPreservationDigest([]byte(`{"nftables":[]}`), 0); err == nil {
		t.Fatal("unknown purpose accepted")
	}
	if _, err := nftPreservationDigest([]byte(`{"nftables":[]}`), activationNFTPreservation); err != nil {
		t.Fatal("complete empty ruleset refused", err)
	}
}

type activationNFTRunner struct {
	t                          *testing.T
	calls, failAt, malformedAt int
	cancel                     func()
	drift                      bool
}

func (runner *activationNFTRunner) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	runner.t.Helper()
	if stdin != nil || strings.Join(args, " ") != "-j list ruleset" {
		runner.t.Fatal("non-read-only or unbounded kernel query")
	}
	runner.calls++
	if runner.calls == runner.failAt {
		return nil, errors.New("private command failure")
	}
	if runner.calls == runner.malformedAt {
		return []byte(`{"nftables":null}`), nil
	}
	raw := strings.ReplaceAll(inactiveNativeNFTFixture, "administrator", "syswarden")
	if runner.calls == 2 && runner.drift {
		raw = strings.Replace(raw, `"policy":"drop"`, `"policy":"accept"`, 1)
	}
	if runner.calls == 2 && runner.cancel != nil {
		runner.cancel()
	}
	return []byte(raw), nil
}
func TestActivationNFTUsesFixedPinnedExecutableAndDoubleRead(t *testing.T) {
	for _, kind := range []string{"valid", "drift", "first-failure", "second-failure", "malformed-first", "malformed-second", "cancelled", "cancel-second", "factory-failure", "nil-runner"} {
		t.Run(kind, func(t *testing.T) {
			runner := &activationNFTRunner{t: t, drift: kind == "drift"}
			if kind == "first-failure" {
				runner.failAt = 1
			}
			if kind == "second-failure" {
				runner.failAt = 2
			}
			if kind == "malformed-first" {
				runner.malformedAt = 1
			}
			if kind == "malformed-second" {
				runner.malformedAt = 2
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "cancelled" {
				cancel()
			}
			if kind == "cancel-second" {
				runner.cancel = cancel
			}
			factoryCalls := 0
			factory := func(path string) (nftCommandRunner, error) {
				factoryCalls++
				if path != "/usr/sbin/nft" {
					t.Fatal("activation used an inherited executable selection")
				}
				if kind == "factory-failure" {
					return nil, errors.New("missing trusted tool")
				}
				if kind == "nil-runner" {
					return nil, nil
				}
				return runner, nil
			}
			_, err := observeActivationNFTWith(ctx, factory)
			if (err == nil) != (kind == "valid") {
				t.Fatalf("read-only ruleset witness: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "private command failure") {
				t.Fatal("private diagnostic exposed")
			}
			if kind == "cancelled" && factoryCalls != 0 {
				t.Fatal("cancelled capture resolved an executable")
			}
			if runner.calls > 2 {
				t.Fatal("unbounded observer retry")
			}
			if kind == "valid" && runner.calls != 2 {
				t.Fatal("unconfirmed ruleset accepted")
			}
		})
	}
	// Deliberately incomplete dependency cases must fail before command dispatch.
	for _, check := range []context.Context{nil, t.Context()} {
		if _, err := observeActivationNFTWith(check, nil); err == nil {
			t.Fatal("incomplete observer dependencies accepted")
		}
	}
}
