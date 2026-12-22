package fleetconsole

import (
	"slices"
	"strconv"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func TestFleetRateSectorsExactPartition(t *testing.T) {
	maximum := strconv.Itoa(v5.MaxNodeRateMembers)
	for _, tc := range []struct {
		eligible, matched, other, unknown, stale string
		rate                                     v5.Field
		want                                     []sector
	}{
		{"12", "9", "1", "1", "1", v5.Field{State: v5.Partial, Value: "75.00"}, []sector{
			{"matched", 9, 3, 0}, {"other", 1, 11, 9}, {"unknown", 1, 11, 10}, {"stale", 1, 11, 11},
		}},
		{"6", "4", "0", "1", "1", v5.Field{State: v5.Partial, Value: "66.67"}, []sector{
			{"matched", 4, 2, 0}, {"unknown", 1, 5, 4}, {"stale", 1, 5, 5},
		}},
		{"2", "0", "0", "0", "2", v5.Field{State: v5.Stale, Value: "0.00"}, []sector{{"stale", 2, 0, 0}}},
		{maximum, maximum, "0", "0", "0", v5.Field{State: v5.Present, Value: "100.00"}, []sector{{"matched", v5.MaxNodeRateMembers, 0, 0}}},
	} {
		card := v5.FleetRateCard{Eligible: tc.eligible, Matched: tc.matched, OtherCount: tc.other, UnknownCount: tc.unknown,
			StaleCount: tc.stale, Excluded: "0", Minimum: tc.eligible, Rate: tc.rate}
		if got, ok := sectors(card); !ok || !slices.Equal(got, tc.want) {
			t.Errorf("eligible %s produced %v", tc.eligible, got)
		}
	}
}

func TestFleetRateSectorsWithholdSmallSamples(t *testing.T) {
	for _, sample := range []struct{ eligible, excluded string }{{"0", "0"}, {"0", "1"}, {"2", "1"}} {
		card := v5.FleetRateCard{Eligible: sample.eligible, Minimum: "3", Excluded: sample.excluded, Rate: v5.Field{State: v5.Unavailable}}
		if got, ok := sectors(card); !ok || got != nil {
			t.Fatal("unavailable sample must have no sectors")
		}
		for _, field := range []*string{
			&card.Matched, &card.OtherCount, &card.UnknownCount, &card.StaleCount,
			&card.Rate.Value, &card.Other.Value, &card.Unknown.Value, &card.Stale.Value,
		} {
			*field = "0"
			if got, ok := sectors(card); ok || got != nil {
				t.Fatal("unavailable card retained an outcome")
			}
			*field = ""
		}
	}
}

func TestFleetRateSectorsRejectInvalidCounts(t *testing.T) {
	card := v5.FleetRateCard{Eligible: "4", Minimum: "1", Excluded: "2", Matched: "1", OtherCount: "1", UnknownCount: "1", StaleCount: "1",
		Rate: v5.Field{State: v5.Partial, Value: "25.00"}}
	reject := func() {
		t.Helper()
		if got, ok := sectors(card); ok || got != nil {
			t.Fatal("invalid partition returned sectors")
		}
	}
	for _, field := range []*string{&card.Eligible, &card.Minimum, &card.Excluded, &card.Matched, &card.OtherCount, &card.UnknownCount, &card.StaleCount} {
		valid := *field
		for _, bad := range []string{"", "-1", "+1", "01", " 1", "1.0", "9223372036854775808", "18446744073709551616"} {
			*field = bad
			reject()
		}
		*field = valid
	}
	for _, stale := range []string{"0", "2", "9223372036854775807"} {
		card.StaleCount = stale
		reject()
	}
	card.StaleCount = "1"
	card.Minimum = "0"
	reject()
	card.Minimum = "1"
	card.Excluded = strconv.Itoa(v5.MaxNodeRateMembers)
	reject()
	card.Excluded = "0"
	card.Eligible = strconv.Itoa(v5.MaxNodeRateMembers + 1)
	card.Matched = strconv.Itoa(v5.MaxNodeRateMembers - 2)
	reject()
	card.Eligible, card.Matched = "4", "1"
	card.Rate.State = v5.Unavailable
	reject()
}
