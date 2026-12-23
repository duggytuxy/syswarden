package feedreview

import (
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
	if validFeedNetworks(c.manifest.Parts, c.packet.Parts, 4, nil) {
		t.Fatal("excessive network count accepted")
	}
	if !validFeedNetworks(c.manifest.Parts, c.packet.Parts, 5, nil) {
		t.Fatal("disjoint adjacent prefixes or numeric address order rejected")
	}
}
