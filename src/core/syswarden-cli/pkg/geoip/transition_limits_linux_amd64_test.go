package geoip

import (
	"strings"
	"testing"
)

func TestMaxMindTransitionBudgetsKeepBothDirectionsSeparate(t *testing.T) {
	const allIPv6 = "340282366920938463463374607431768211456"
	moves := CountryTransitions{"4294967296", allIPv6, "0", "18446744073709551616"}
	exact := CountryTransitionLimits(moves)
	if !exact.permits(moves) || exact.permits(moves.reverse()) {
		t.Fatal("direction or maximum lost")
	}
	for _, edit := range []func(*CountryTransitionLimits){
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv4 = "4294967295" },
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv4 = "4294967297" },
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv6 = "340282366920938463463374607431768211455" },
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv6 = "340282366920938463463374607431768211457" },
		func(l *CountryTransitionLimits) { l.BlockToAllowIPv6 = "18446744073709551615" },
	} {
		c := exact
		edit(&c)
		if c.permits(moves) {
			t.Fatal("invalid or exceeded limit")
		}
	}
	for _, raw := range []string{"", "00", "-0", "-1", "+1", "1.0", "1e4", " 1", strings.Repeat("9", 100)} {
		c := exact
		c.BlockToAllowIPv4 = raw
		if c.permits(moves) {
			t.Fatal("invalid decimal accepted")
		}
	}
}
