package barracuda

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	v5 "syswarden-core/contracts/v5"
)

func replayLine(t *testing.T, minute int, first, next string) string {
	t.Helper()
	return strings.ReplaceAll(pairJSON(t, first, next), "T13:00:", fmt.Sprintf("T13:%02d:", minute))
}

func TestBarracudaReplayOrdersWindowsAndDeduplicates(t *testing.T) {
	second := strings.Replace(sample, "row-1", "row-2", 1)
	v6 := strings.NewReplacer("row-1", "row-3", "192.0.2.1", "2001:db8::1").Replace(sample)
	warning := strings.NewReplacer("row-1", "row-4", "DENY", "WARNING").Replace(sample)
	noLock := strings.NewReplacer("row-1", "row-5", "Locked", "None").Replace(sample)
	one := replayLine(t, 0, sample+sample, sample+v6)
	two := replayLine(t, 1, sample+second+warning, second+noLock)
	three := replayLine(t, 2, v6+second, sample)
	raw := one + two + three
	want := v5.BarracudaReplay{Schema: v5.BarracudaReplaySchema, Windows: 3, Deliveries: 12, Unique: 5, LocalRepeats: 3,
		PriorRepeats: 4, Denials: 4, LockReports: 3, Clients: 2, Returning: 1}
	got, err := ReadReplay(iotest.OneByteReader(strings.NewReader(raw)))
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	// Repeats and several lock fields within one window are not returns.
	prev, err := ReadReplay(strings.NewReader(replayLine(t, 0, sample, second) + three))
	if err != nil || prev.Returning != 0 {
		t.Fatal(prev, err)
	}
	maximum := ""
	for i := range v5.MaxBarracudaWindows {
		maximum += replayLine(t, i, strings.Repeat(sample, 256), strings.Repeat(sample, 256))
	}
	all, err := ReadReplay(strings.NewReader(maximum))
	if err != nil || all.Deliveries != 4096 || all.Unique != 1 || all.LocalRepeats != 4088 || all.PriorRepeats != 7 {
		t.Fatal("incorrect accounting at capacity", all, err)
	}
	refuse := func(input io.Reader) {
		t.Helper()
		if got, err := ReadReplay(input); err == nil || got != (v5.BarracudaReplay{}) {
			t.Fatal("released partial report", got)
		}
	}
	refuse(nil)
	refuse(io.MultiReader(strings.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF)))
	for _, bad := range []string{"", one, one + one, two + one, one + strings.Replace(two, "T13:01:01Z", "T13:00:02Z", 1),
		raw[:len(raw)-1], raw + "\n", one + strings.Repeat("x", maxPairBytes) + "\n",
		one + strings.Replace(two, "test-account", "other", 1), one + strings.Replace(two, "storefront", "other", 1),
		one + strings.ReplaceAll(two, "shop", "other"), one + strings.Replace(two, "Locked", "None", 1),
		maximum + replayLine(t, 8, sample, sample)} {
		refuse(strings.NewReader(bad))
	}
}
