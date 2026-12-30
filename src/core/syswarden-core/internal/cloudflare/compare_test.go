package cloudflare

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestCloudflareComparisonRequiresTwoConsistentSiteExports(t *testing.T) {
	pair := sample + "\n" + sample
	conflict := strings.Replace(sample, "block", "allow", 1)
	other := strings.Replace(sample, "shop.", "news.", 1)
	for _, raw := range []string{"", sample, sample + sample, "\n" + pair, pair + "\n", pair + "\n" + sample, pair[:len(pair)-1], sample + "\n" + conflict, other + "\n" + sample, sample + "\n" + other, strings.Repeat(sample, 257) + "\n" + sample, strings.Repeat("x", maxBytes*2+2)} {
		if got, err := Compare(strings.NewReader(raw), selected()); err == nil || got != (Comparison{}) {
			t.Fatal("partial comparison released")
		}
	}
	if got, err := Compare(io.MultiReader(strings.NewReader(pair), iotest.ErrReader(io.ErrUnexpectedEOF)), selected()); err == nil || got != (Comparison{}) {
		t.Fatal("late read error ignored")
	}
	disabled := selected()
	disabled.Enabled = false
	input := strings.NewReader(pair)
	if _, err := Compare(input, disabled); err == nil || input.Len() != len(pair) {
		t.Fatal("disabled scope consumed input")
	}
	full := strings.Repeat(strings.Repeat(" ", maxBytes/maxLines-len(sample))+sample, maxLines)
	got, err := Compare(iotest.OneByteReader(strings.NewReader(full+"\n"+full)), selected())
	if err != nil || got.FirstUnique != 1 || got.Duplicates != 511 || got.Shared != 1 || got.NewRecords != 0 || got.Returning != 0 {
		t.Fatal("exact capacity replay", got, err)
	}
}

func TestCloudflareReturnsRequireLaterIndependentBlocks(t *testing.T) {
	later := strings.Replace(sample, "13:00:00", "13:00:02", 1)
	distinct := strings.Replace(later, "0123456789abcdef", "1123456789abcdef", 1)
	earlier := strings.Replace(distinct, "13:00:02", "12:59:59", 1)
	tied := strings.Replace(distinct, "13:00:02", "13:00:00", 1)
	nonfinal := strings.Replace(distinct, "MatchIndex\":0", "MatchIndex\":1", 1)
	allowed := strings.Replace(distinct, "block", "allow", 1)
	reordered := strings.Replace(sample, `"Action":"block","ClientIP":"192.0.2.1"`, `"ClientIP":"192.0.2.1","Action":"block"`, 1)
	ipv6 := strings.Replace(sample, "192.0.2.1", "2001:db8::1", 1)
	for _, tc := range []struct {
		first, next                                            string
		fresh, shared, dup, blocked, newIP, returns, ambiguous int
	}{
		{sample, sample, 0, 1, 1, 0, 0, 0, 0},
		{sample + sample, reordered + reordered + ipv6, 1, 1, 3, 1, 1, 0, 0},
		{sample, earlier + tied + later, 3, 0, 0, 3, 0, 0, 1},
		{sample, allowed + nonfinal, 2, 0, 0, 0, 0, 0, 0},
		{sample, nonfinal + distinct, 2, 0, 0, 1, 0, 1, 0},
		{sample, distinct + earlier + ipv6, 3, 0, 0, 3, 1, 1, 0},
		{sample, earlier + ipv6 + distinct, 3, 0, 0, 3, 1, 1, 0},
		{later + sample, distinct, 1, 0, 0, 1, 0, 0, 1},
		{sample + nonfinal, distinct, 1, 0, 0, 1, 0, 0, 1},
		{allowed, sample, 1, 0, 0, 1, 1, 0, 0},
	} {
		c, err := Compare(strings.NewReader(tc.first+"\n"+tc.next), selected())
		if err != nil || c.Schema != "syswarden.cloudflare-comparison.v1" || c.NewRecords != tc.fresh || c.Shared != tc.shared || c.Duplicates != tc.dup || c.Blocks != tc.blocked || c.FirstSeen != tc.newIP || c.Returning != tc.returns || c.Unconfirmed != tc.ambiguous {
			t.Fatal("incorrect return classification", c, err)
		}
	}
}
