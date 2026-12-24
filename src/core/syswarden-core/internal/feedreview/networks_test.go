package feedreview

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func TestFeedSignedNetworkRejection(t *testing.T) {
	for _, tc := range []struct {
		name string
		part int
		body string
	}{
		{"opaque IPv4", 0, "opaque test bytes for ipv4"},
		{"opaque IPv6", 1, "opaque test bytes for ipv6"},
		{"web response", 1, "<html>error</html>\n"},
		{"missing terminator", 0, "1.1.1.1\n8.8.8.8"},
		{"empty record", 0, "1.1.1.1\n\n"},
		{"CRLF", 0, "1.1.1.1\r\n"},
		{"whitespace", 1, " 2400:1::1\n"},
		{"comment", 0, "# comment\n1.1.1.1\n"},
		{"IPv4 as IPv6", 1, "1.1.1.1\n"},
		{"IPv6 as IPv4", 0, "2400:1::1\n"},
		{"mapped", 1, "::ffff:1.1.1.1\n"},
		{"local", 0, "10.0.0.1\n"},
		{"special use", 1, "2001:db8::1\n"},
		{"too broad IPv4", 0, "8.8.8.0/23\n"},
		{"too broad IPv6", 1, "2400:1::/63\n"},
		{"host bits", 0, "8.8.8.1/24\n"},
		{"alternate spelling", 1, "2400:0001::1\n"},
		{"duplicate", 0, "8.8.8.8\n8.8.8.8/32\n"},
		{"overlap", 1, "2400:1::/64\n2400:1::4\n"},
		{"out of order", 0, "11.1.1.1\n8.8.8.8\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newReview(t)
			data := []byte(tc.body)
			c.packet.Parts[tc.part] = data
			part := &c.manifest.Parts[tc.part]
			part.Size, part.SHA256 = len(data), fingerprint(data)
			// Both signatures and the packet digest are valid for these bytes.
			c.publish(t)
			c.approve(t)
			before := c.grant.Selection
			reject(t, c)
			history := missedPublications(t, c, 2)
			if got, err := c.catchUp(history); !errors.Is(err, ErrUnavailable) || got != (View{}) || c.grant.Selection != before {
				t.Fatal("invalid signed networks returned a view or changed the checkpoint")
			}
		})
	}
}

func TestFeedNetworkBudget(t *testing.T) {
	c := newReview(t)
	// Combined count crosses the packet budget even though neither part does.
	c.packet.Parts[0] = []byte("8.8.8.0/25\n8.8.8.128/25\n11.1.1.1\n")
	if c.grant.Selection.validFeedNetworks(c.manifest.Parts, c.packet.Parts, 4, nil) {
		t.Fatal("excessive network count accepted")
	}
	if !c.grant.Selection.validFeedNetworks(c.manifest.Parts, c.packet.Parts, 5, nil) {
		t.Fatal("disjoint adjacent prefixes or numeric address order rejected")
	}
}

func TestFeedConsumerAddressLimits(t *testing.T) {
	// Each signed part has exactly two entries. One IPv4 /24 and a
	// host cover 257 addresses. The IPv6 /64 plus a host cover 2^64+1.
	const exact6 = "18446744073709551617"
	for _, tc := range []struct {
		v4, v6 string
		pass   bool
	}{
		{"257", exact6, true}, {"258", "18446744073709551618", true},
		{"256", exact6, false}, {"257", "18446744073709551616", false},
		{"257", "18446744073709551615", false},
	} {
		c := newReview(t)
		s := &c.grant.Selection
		s.EntryLimits = FeedEntryLimits{FeedEntryRange{2, 2}, FeedEntryRange{2, 2}}
		c.approve(t)
		original, err := c.read()
		if err != nil || original.EntryLimits != "within_limits" || original.AddressLimits != "not_checked" {
			t.Fatal("entry bounds claimed address coverage", err)
		}
		if data, err := json.Marshal(s); err != nil || bytes.Contains(data, []byte(`"AddressLimits"`)) {
			t.Fatal("disabled address limits changed the original preview")
		}
		s.AddressLimits = FeedAddressLimits{tc.v4, tc.v6}
		reject(t, c)
		c.approve(t)
		before := *s
		check := func(v View, err error) {
			t.Helper()
			if *s != before {
				t.Fatal("address checks changed consumer authority")
			}
			if !tc.pass {
				if !errors.Is(err, ErrUnavailable) || v != (View{}) {
					t.Fatal("excessive address coverage accepted", tc)
				}
				return
			}
			if err != nil || v.AddressLimits != "within_limits" || v.EntryLimits != "within_limits" ||
				v.PreviewSHA256 == original.PreviewSHA256 || v.Applied != "unknown" || v.Enforced != "unknown" {
				t.Fatal("invalid address coverage result", tc, err)
			}
		}
		check(c.read())
		history := missedPublications(t, c, 2)
		check(c.catchUp(history))
		s.AddressLimits = FeedAddressLimits{}
		if v, err := c.catchUp(history); !errors.Is(err, ErrUnavailable) || v != (View{}) {
			t.Fatal("approval survived removal of address limits")
		}
	}
}

func TestFeedAddressLimitsRequireCanonicalSelection(t *testing.T) {
	c := newReview(t)
	s := &c.grant.Selection
	s.EntryLimits = FeedEntryLimits{FeedEntryRange{2, 2}, FeedEntryRange{2, 2}}
	for _, limits := range []FeedAddressLimits{
		{"", "2"}, {"2", ""}, {"2", "0"}, {"1", "2"}, {"2", "-2"},
		{"02", "2"}, {"2", "+2"}, {"2", " 2"}, {"2", "2.0"}, {"4294967297", "2"},
		{"2", "340282366920938463463374607431768211457"},
	} {
		s.AddressLimits = limits
		if preview, err := PreviewSHA256(*s, c.packet.Manifest); preview != "" || !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid address limit received a preview", limits)
		}
	}
	s.IPv4, s.EntryLimits = false, FeedEntryLimits{}
	c.manifest.Parts, c.packet.Parts = c.manifest.Parts[1:], c.packet.Parts[1:]
	c.publish(t)
	s.AddressLimits = FeedAddressLimits{"257", "18446744073709551617"}
	if preview, err := PreviewSHA256(*s, c.packet.Manifest); preview != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatal("unselected family received an address limit")
	}
	s.AddressLimits.IPv4 = ""
	c.approve(t)
	if got, err := c.read(); err != nil || got.AddressLimits != "within_limits" || got.EntryLimits != "not_checked" {
		t.Fatal("single-family coverage required an entry policy", err)
	}
}

func TestFeedConsumerSignedEntryLimits(t *testing.T) {
	for _, family := range []string{"ipv4", "ipv6"} {
		for _, bounds := range []FeedEntryRange{{1, 1}, {1, 2}, {2, 2}, {2, 3}, {3, 5}} {
			c := newReview(t)
			original, err := c.read()
			if err != nil || original.EntryLimits != "not_checked" {
				t.Fatal("original review claimed local entry checks", err)
			}
			limits := FeedEntryLimits{IPv4: FeedEntryRange{1, 3}, IPv6: FeedEntryRange{1, 3}}
			if family == "ipv4" {
				limits.IPv4 = bounds
			} else {
				limits.IPv6 = bounds
			}
			c.grant.Selection.EntryLimits = limits
			reject(t, c) // The prior approval covered the same packet without limits.
			c.approve(t)
			check := func(v View, err error) {
				t.Helper()
				if bounds.Min > 2 || bounds.Max < 2 {
					if !errors.Is(err, ErrUnavailable) || v != (View{}) {
						t.Fatal("unexpected signed entry count accepted", family, bounds)
					}
					return
				}
				if err != nil || v.EntryLimits != "within_limits" || v.PreviewSHA256 == original.PreviewSHA256 ||
					v.Verified != "signature_and_bytes" || v.Applied != "unknown" || v.Enforced != "unknown" {
					t.Fatal("invalid entry review", family, bounds, err)
				}
			}
			check(c.read())
			history := missedPublications(t, c, 2)
			check(c.catchUp(history))
		}
	}
}

func TestFeedEntryLimitsRequireSelectedFamilies(t *testing.T) {
	c := newReview(t)
	s := &c.grant.Selection
	for _, limits := range []FeedEntryLimits{
		{IPv4: FeedEntryRange{1, 2}}, {IPv6: FeedEntryRange{1, 2}},
		{FeedEntryRange{0, 3}, FeedEntryRange{2, 3}},
		{FeedEntryRange{1, 2}, FeedEntryRange{3, 2}},
		{FeedEntryRange{1, maxFeedNetworks + 1}, FeedEntryRange{1, 1}},
		{FeedEntryRange{maxFeedNetworks, maxFeedNetworks}, FeedEntryRange{1, 1}},
	} {
		s.EntryLimits = limits
		if preview, err := PreviewSHA256(*s, c.packet.Manifest); preview != "" || !errors.Is(err, ErrUnavailable) {
			t.Fatal("impossible entry policy received a preview", limits)
		}
	}
	s.IPv4 = false
	c.manifest.Parts, c.packet.Parts = c.manifest.Parts[1:], c.packet.Parts[1:]
	c.publish(t)
	s.EntryLimits = FeedEntryLimits{FeedEntryRange{1, 3}, FeedEntryRange{2, 2}}
	if preview, err := PreviewSHA256(*s, c.packet.Manifest); preview != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatal("unselected family received an entry policy")
	}
	s.EntryLimits.IPv4 = FeedEntryRange{}
	c.approve(t)
	if got, err := c.read(); err != nil || got.EntryLimits != "within_limits" || !got.IPv6 || got.IPv4 {
		t.Fatal("single IPv6 selection checked against the wrong range", err)
	}
}

func TestFeedEntryLimitsRequireFreshApproval(t *testing.T) {
	c := newReview(t)
	s := &c.grant.Selection
	if data, err := json.Marshal(s); err != nil || bytes.Contains(data, []byte(`"EntryLimits"`)) {
		t.Fatal("empty local ranges changed the original preview encoding", err)
	}
	s.EntryLimits = FeedEntryLimits{FeedEntryRange{1, 2}, FeedEntryRange{2, 3}}
	c.approve(t)
	calls := 0
	got, err := Read(c.reader, c.rows[0], c.rows[1], func() (Grant, error) {
		calls++
		if calls == 2 {
			// Both policies admit the packet. Only the first was approved.
			s.EntryLimits.IPv4.Max++
		}
		return c.grant, nil
	}, c.packet)
	if calls != 2 || !errors.Is(err, ErrUnavailable) || got != (View{}) {
		t.Fatal("local limits changed during verification", calls, err)
	}
	reject(t, c)
	c.approve(t)
	if got, err := c.read(); err != nil || got.EntryLimits != "within_limits" {
		t.Fatal("fresh local approval rejected", err)
	}
	s.EntryLimits = FeedEntryLimits{}
	reject(t, c)
}
