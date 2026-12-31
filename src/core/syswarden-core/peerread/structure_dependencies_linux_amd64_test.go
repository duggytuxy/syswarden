package peerread

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestCollectorChecksRespectSharedTableDependencies(t *testing.T) {
	b := NewSyntheticStructureBatch(t, "expired wait")
	now := b.View.AssessedAt()
	read := func(allow bool) ([]StructureFollowUp, error) {
		t.Helper()
		at, until, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples, now.Add(5*time.Second), allow, false)
		if err == nil && (!at.Equal(now) || !until.Equal(now.Add(4*time.Second)) || len(rows) != 3) {
			t.Fatal("changed the collector window")
		}
		return rows, err
	}
	for _, target := range []struct {
		input, ingress, forward, declared string
		shared, chain, device, refresh    bool
	}{
		{"missing", "matched", "missing", "missing", true, false, false, false},
		{"missing", "missing", "missing", "missing", true, false, true, false},
		{"matched", "missing", "missing", "unknown", false, true, true, true},
		{"matched", "matched", "mismatch", "matched", false, false, false, false},
	} {
		// Give an expired sample the very same findings as the current
		// receipt. Only the current receipt can support dependency advice.
		for _, i := range []int{0, 2} {
			s := &b.Samples[i]
			r, err := v5.DecodeNativeDeclared(s.Wire)
			if err != nil {
				t.Fatal(err)
			}
			r.Input, r.Ingress, r.Forward, r.Declared = target.input, target.ingress, target.forward, target.declared
			s.Wire, err = v5.EncodeNativeDeclared(r)
			if err != nil {
				t.Fatal(err)
			}
			s.Digest = sha256.Sum256(s.Wire)
		}
		rows, err := read(true)
		if err != nil || !strings.Contains(rows[2].Check, "discard the expired findings") || !strings.Contains(rows[1].Check, "collector availability") {
			t.Fatal("wrong gap or expiry guidance", err)
		}
		for label, show := range map[string]bool{
			"shared input table": target.shared, "forwarding chain": target.chain,
			"separate ingress table": target.device, "inconclusive layers": target.refresh,
		} {
			for i, row := range rows {
				if strings.Contains(row.Check, label) != (i == 0 && show) || row.StructureTimeline != (StructureTimeline{Source: row.Source}) {
					t.Fatal("wrong dependency or unauthorized timing", label, row.Check)
				}
			}
		}
	}
	if out, err := read(false); err != ErrAuthority || out != nil {
		t.Fatal("unapproved advice disclosed")
	}
	b.Samples[2].Digest[0] ^= 1
	if out, err := read(true); err != ErrAuthority || out != nil {
		t.Fatal("changed pin released partial advice")
	}
}
