package peerread

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestCollectorRefreshAdvicePreservesMixedAndExpiredFindings(t *testing.T) {
	b := NewSyntheticStructureBatch(t, "expired wait")
	now := b.View.AssessedAt()
	end := now.Add(5 * time.Second)
	read := func(allow bool) ([]StructureFollowUp, error) {
		t.Helper()
		at, until, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples, end, allow, false)
		// Its expired firewall observation has no current findings,
		// but the original collector report still limits the read.
		if err == nil && (!at.Equal(now) || !until.Equal(now.Add(4*time.Second)) || len(rows) != 3) {
			t.Fatal("lost a position or changed the assessment window")
		}
		return rows, err
	}
	first := &b.Samples[0]
	receipt, err := v5.DecodeNativeDeclared(first.Wire)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Declared = "unknown"
	for _, full := range []bool{false, true} {
		want := "inconclusive layers"
		if full {
			receipt.Generation = 0
			receipt.Input, receipt.Ingress, receipt.Forward = "unknown", "unknown", "unknown"
			want = "all four layers"
		}
		first.Wire, err = v5.EncodeNativeDeclared(receipt)
		if err != nil {
			t.Fatal(err)
		}
		first.Digest = sha256.Sum256(first.Wire)
		if rows, err := read(false); rows != nil || err != ErrAuthority {
			t.Fatal("unauthorized follow-up")
		}
		rows, err := read(true)
		if err != nil {
			t.Fatal(err)
		}
		for i, check := range []string{want, "collector availability", "discard the expired findings"} {
			source := []string{"Supplied", "No report", "Supplied"}[i]
			row := rows[i]
			if row.StructureTimeline != (StructureTimeline{Source: source}) || !strings.Contains(row.Check, check) {
				t.Fatal("wrong check or unauthorized timing", i, check, row.Source, row.Check)
			}
			if data, err := json.Marshal(row); err != nil || string(data) != "{}" {
				t.Fatal("private advice serialized")
			}
		}
	}
	b.Samples[2].Digest[0] ^= 1
	if rows, err := read(true); rows != nil || err != ErrAuthority {
		t.Fatal("changed expired pin disclosed partial guidance")
	}
}
