package v5

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

func feedSnapshotExample() FeedSnapshot {
	return FeedSnapshot{
		Publisher:    NodeIdentity{ClusterID: "test", NodeID: "publisher", Epoch: "first"},
		Scope:        RateReference{Ref: "scope.test", SHA256: strings.Repeat("a", 64)},
		SourceSHA256: strings.Repeat("b", 64), ConfigSHA256: strings.Repeat("c", 64),
		ProvenanceSHA256: strings.Repeat("d", 64), KeySHA256: strings.Repeat("e", 64),
		Epoch: 7, Generation: 1, ObservedAt: 1, ExpiresAt: 86401,
		Parts: []FeedPart{
			{Family: "ipv4", Size: 1, SHA256: strings.Repeat("f", 64)},
			{Family: "ipv6", Size: MaxFeedPartBytes, SHA256: strings.Repeat("1", 64)},
		},
	}
}

func TestFeedSnapshotWire(t *testing.T) {
	s := feedSnapshotExample()
	want := `{"schema":"syswarden.feed-snapshot.v1","publisher":{"cluster_id":"test","node_id":"publisher","epoch":"first"},` +
		`"scope":{"ref":"scope.test","sha256":"` + s.Scope.SHA256 + `"},"source_sha256":"` + s.SourceSHA256 +
		`","config_sha256":"` + s.ConfigSHA256 + `","provenance_sha256":"` + s.ProvenanceSHA256 +
		`","key_sha256":"` + s.KeySHA256 + `","previous_sha256":"","epoch":"7","generation":"1",` +
		`"observed_at":1,"expires_at":86401,"parts":[{"family":"ipv4","size":1,"sha256":"` + s.Parts[0].SHA256 +
		`"},{"family":"ipv6","size":8388608,"sha256":"` + s.Parts[1].SHA256 + `"}]}`
	if data, err := EncodeFeedSnapshot(s); err != nil || string(data) != want {
		t.Fatal("feed snapshot wire contract changed", err)
	}

	v4, v6 := s, s
	v4.Parts, v6.Parts = s.Parts[:1], s.Parts[1:]
	v6.Epoch, v6.Generation = math.MaxUint64-1, math.MaxUint64-1
	v6.PreviousSHA256 = strings.Repeat("2", 64)
	v6.ObservedAt, v6.ExpiresAt = 253402300798, 253402300799
	for _, input := range []FeedSnapshot{s, v4, v6} {
		data, err := EncodeFeedSnapshot(input)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeFeedSnapshot(data)
		if err != nil || !reflect.DeepEqual(got, input) {
			t.Fatal("feed snapshot round trip lost fields", err)
		}
		if again, err := EncodeFeedSnapshot(got); err != nil || !bytes.Equal(again, data) {
			t.Fatal("feed snapshot bytes changed", err)
		}
	}
}

func requireFeedSnapshotRejection(t *testing.T, data []byte) {
	t.Helper()
	got, err := DecodeFeedSnapshot(data)
	if err != ErrInvalidFeedSnapshot || !reflect.DeepEqual(got, FeedSnapshot{}) {
		t.Fatal("invalid feed snapshot yielded a result or unexpected error", err)
	}
}

func TestFeedSnapshotRejectsInvalidValues(t *testing.T) {
	zero := strings.Repeat("0", 64)
	for name, change := range map[string]func(*FeedSnapshot){
		"publisher":           func(s *FeedSnapshot) { s.Publisher.NodeID = "" },
		"scope":               func(s *FeedSnapshot) { s.Scope.Ref = "bad/path" },
		"scope digest":        func(s *FeedSnapshot) { s.Scope.SHA256 = zero },
		"source":              func(s *FeedSnapshot) { s.SourceSHA256 = strings.Repeat("A", 64) },
		"configuration":       func(s *FeedSnapshot) { s.ConfigSHA256 = zero },
		"provenance":          func(s *FeedSnapshot) { s.ProvenanceSHA256 = strings.Repeat("g", 64) },
		"key":                 func(s *FeedSnapshot) { s.KeySHA256 = "" },
		"zero epoch":          func(s *FeedSnapshot) { s.Epoch = 0 },
		"reserved epoch":      func(s *FeedSnapshot) { s.Epoch = math.MaxUint64 },
		"zero generation":     func(s *FeedSnapshot) { s.Generation = 0 },
		"reserved generation": func(s *FeedSnapshot) { s.Generation = math.MaxUint64 },
		"previous on first":   func(s *FeedSnapshot) { s.PreviousSHA256 = s.KeySHA256 },
		"missing previous":    func(s *FeedSnapshot) { s.Generation = 2 },
		"zero previous":       func(s *FeedSnapshot) { s.Generation, s.PreviousSHA256 = 2, zero },
		"observation":         func(s *FeedSnapshot) { s.ObservedAt, s.ExpiresAt = 0, 1 },
		"empty lifetime":      func(s *FeedSnapshot) { s.ExpiresAt = s.ObservedAt },
		"reversed lifetime":   func(s *FeedSnapshot) { s.ObservedAt, s.ExpiresAt = 2, 1 },
		"excess lifetime":     func(s *FeedSnapshot) { s.ExpiresAt++ },
		"year overflow":       func(s *FeedSnapshot) { s.ObservedAt, s.ExpiresAt = 253402300799, 253402300800 },
		"empty parts":         func(s *FeedSnapshot) { s.Parts = []FeedPart{} },
		"too many parts":      func(s *FeedSnapshot) { s.Parts = append(s.Parts, s.Parts[0]) },
		"unknown family":      func(s *FeedSnapshot) { s.Parts[0].Family = "ipv3" },
		"duplicate family":    func(s *FeedSnapshot) { s.Parts[1].Family = "ipv4" },
		"reversed families":   func(s *FeedSnapshot) { s.Parts[0], s.Parts[1] = s.Parts[1], s.Parts[0] },
		"empty part":          func(s *FeedSnapshot) { s.Parts[0].Size = 0 },
		"negative size":       func(s *FeedSnapshot) { s.Parts[0].Size = -1 },
		"oversize part":       func(s *FeedSnapshot) { s.Parts[1].Size++ },
		"part digest":         func(s *FeedSnapshot) { s.Parts[1].SHA256 = zero },
	} {
		t.Run(name, func(t *testing.T) {
			s := feedSnapshotExample()
			change(&s)
			if data, err := EncodeFeedSnapshot(s); data != nil || err != ErrInvalidFeedSnapshot {
				t.Fatal("encoded invalid feed snapshot", err)
			}
			raw, err := json.Marshal(feedSnapshotDocument{Schema: FeedSnapshotSchema, FeedSnapshot: s})
			if err != nil {
				t.Fatal(err)
			}
			requireFeedSnapshotRejection(t, raw)
		})
	}
}

func TestFeedSnapshotRejectsNoncanonicalBytes(t *testing.T) {
	good, err := EncodeFeedSnapshot(feedSnapshotExample())
	if err != nil {
		t.Fatal(err)
	}
	replace := func(from, to string) []byte {
		return bytes.Replace(good, []byte(from), []byte(to), 1)
	}
	for name, data := range map[string][]byte{
		"empty":            nil,
		"oversize":         bytes.Repeat([]byte(" "), MaxFeedSnapshotBytes+1),
		"newline":          append(bytes.Clone(good), '\n'),
		"trailing value":   append(bytes.Clone(good), good...),
		"invalid UTF-8":    replace("publisher", "\xff"),
		"schema version":   replace("syswarden.feed-snapshot.v1", "syswarden.feed-snapshot.v2"),
		"missing field":    replace(`"previous_sha256":"",`, ""),
		"null digest":      replace(`"previous_sha256":""`, `"previous_sha256":null`),
		"duplicate field":  replace(`"size":1`, `"size":1,"size":1`),
		"unknown field":    replace(`"size":1`, `"size":1,"extra":false`),
		"case alias":       replace(`"node_id"`, `"NODE_ID"`),
		"escaped alias":    replace(`"parts"`, `"\u0070arts"`),
		"field order":      replace(`"family":"ipv4","size":1`, `"size":1,"family":"ipv4"`),
		"unquoted counter": replace(`"generation":"1"`, `"generation":1`),
		"counter padding":  replace(`"generation":"1"`, `"generation":"01"`),
		"counter overflow": replace(`"generation":"1"`, `"generation":"18446744073709551616"`),
	} {
		t.Run(name, func(t *testing.T) {
			requireFeedSnapshotRejection(t, data)
		})
	}
}
