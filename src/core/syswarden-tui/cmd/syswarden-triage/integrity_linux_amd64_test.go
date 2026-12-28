package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	integrityFixtures = "../../../syswarden-core/incident/testdata/"
	integrityAt       = 1700000000
	integrityUntil    = 1700000060
)

func integritySample(t *testing.T) ([]byte, grant) {
	t.Helper()
	data, err := os.ReadFile(integrityFixtures + "integrity-page.json")
	if err != nil {
		t.Fatal(err)
	}
	const pin = "572e0ed27ea623762b7a94d22fd62a344ad15d81e4841c2f4396e90ef5390cd7"
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pin {
		t.Fatal("unexpected synthetic integrity page")
	}
	return data, grant{Schema: "syswarden.integrity-page-grant.v1", Scope: strings.Repeat("c", 64), Selection: strings.Repeat("a", 64), Revision: 7, SHA256: pin}
}

func TestTriageIntegritySamePage(t *testing.T) {
	data, g := integritySample(t)
	want, err := os.ReadFile(integrityFixtures + "integrity-review.txt")
	if err != nil {
		t.Fatal(err)
	}
	v, out := pageDelivery(t, data, g)
	v.now = func() time.Time { return time.Unix(integrityAt, 0) }
	if !v.run([]string{"--trusted-fd=3", "--integrity"}, out) {
		t.Fatal("valid integrity delivery refused")
	}
	if got := output(t, out); got != string(want) || strings.Count(got, "\n") != 9 || !strings.HasSuffix(got, "\n") {
		t.Fatal("standalone reader differs from the nine core review lines")
	}
}

func TestTriageIntegrityNoUnauthorizedOutput(t *testing.T) {
	data, g := integritySample(t)
	args := []string{"--trusted-fd=3", "--integrity"}
	testNoUnauthorizedOutput(t, data, g, args, integrityAt, integrityUntil)
	v, out := pageDelivery(t, data, g)
	v.now = func() time.Time { return time.Unix(integrityAt, -1) }
	if v.run(args, out) || output(t, out) != "" {
		t.Fatal("future integrity page disclosed")
	}
}

func TestTriageIntegrityCommandBoundary(t *testing.T) {
	data, g := integritySample(t)
	v, out := pageDelivery(t, data, g)
	v.now = func() time.Time {
		t.Fatal("unexpected arguments reached the renderer")
		return time.Time{}
	}
	for _, args := range [][]string{
		{"--integrity"},
		{"--integrity", "--trusted-fd=3"},
		{"--trusted-fd=4", "--integrity"},
		{"--trusted-fd=3", "--integrity=true"},
		{"--trusted-fd=3", "--integrity", "--integrity"},
		{"--trusted-fd=3", "--coverage", "--integrity"},
		{"--trusted-fd=3", "--integrity", "--coverage"},
		{"--trusted-fd=3", "--l4-l7", "--integrity"},
		{"--trusted-fd=3", "--integrity", "--l4-l7"},
		{"--trusted-fd=3", "--integrity", "extra"},
	} {
		if v.run(args, out) || output(t, out) != "" {
			t.Fatal("unsupported integrity arguments accepted")
		}
	}
}

func TestTriageIntegrityModeBoundary(t *testing.T) {
	data, g := integritySample(t)
	v1, g1 := sample(t)
	v2, g2 := coverageSample(t)
	integrity := []string{"--trusted-fd=3", "--integrity"}
	for _, fleet := range []struct {
		name string
		page []byte
		g    grant
		args []string
	}{
		{"legacy", v1, g1, []string{"--trusted-fd=3"}},
		{"coverage", v2, g2, []string{"--trusted-fd=3", "--coverage"}},
	} {
		// Change only the grant schema. Keep each page, clock and binding valid.
		fleetGrant, integrityGrant := g, fleet.g
		fleetGrant.Schema, integrityGrant.Schema = fleet.g.Schema, g.Schema
		for _, tc := range []struct {
			name string
			page []byte
			g    grant
			args []string
			now  int64
		}{
			{"integrity grant in fleet mode", data, g, fleet.args, integrityAt},
			{"fleet grant in integrity mode", fleet.page, fleet.g, integrity, 1767225603},
			{"integrity page with fleet grant", data, fleetGrant, integrity, integrityAt},
			{"fleet page with integrity grant", fleet.page, integrityGrant, fleet.args, 1767225603},
			{"integrity page in fleet mode", data, fleetGrant, fleet.args, integrityAt},
			{"fleet page in integrity mode", fleet.page, integrityGrant, integrity, 1767225603},
		} {
			t.Run(fleet.name+"/"+tc.name, func(t *testing.T) {
				v, out := pageDelivery(t, tc.page, tc.g)
				v.now = func() time.Time { return time.Unix(tc.now, 0) }
				if v.run(tc.args, out) || output(t, out) != "" {
					t.Fatal("mismatched delivery disclosed")
				}
			})
		}
	}
}

func TestTriageIntegrityDescriptorLimit(t *testing.T) {
	data, g := integritySample(t)
	for _, size := range []int{2048, 2049} {
		// Both pages are noncanonical with a matching digest. Only the smaller
		// one should pass the descriptor size check and reach the decoder.
		padded := append(bytes.Clone(data), bytes.Repeat([]byte(" "), size-len(data))...)
		sum := sha256.Sum256(padded)
		g.SHA256 = hex.EncodeToString(sum[:])
		v, out := pageDelivery(t, padded, g)
		reached := false
		v.now = func() time.Time {
			reached = true
			return time.Unix(integrityAt, 0)
		}
		if v.run([]string{"--trusted-fd=3", "--integrity"}, out) || output(t, out) != "" || reached != (size == 2048) {
			t.Fatalf("incorrect handling of a %d-byte integrity page", size)
		}
	}
}

func TestTriageIntegrityReplacement(t *testing.T) {
	data, g := integritySample(t)
	auth, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"page", "grant", "output"} {
		t.Run(name, func(t *testing.T) {
			v, out := pageDelivery(t, data, g)
			target, content := v.page, data
			switch name {
			case "grant":
				target, content = v.trust, auth
			case "output":
				target, content = out, nil
			}
			replacement := privateFile(t, content)
			calls := 0
			v.now = func() time.Time {
				calls++
				if calls == 2 {
					// Replace a private file with identical bytes after the read.
					if err := os.Rename(replacement.Name(), target.Name()); err != nil {
						t.Fatal(err)
					}
				}
				return time.Unix(integrityAt, 0)
			}
			if v.run([]string{"--trusted-fd=3", "--integrity"}, out) || calls != 2 || output(t, out) != "" {
				t.Fatal("replacement did not stop delivery")
			}
		})
	}
}
