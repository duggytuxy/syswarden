package v5

import (
	"bytes"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlockDetailBindsInvestigationAndLifetime(t *testing.T) {
	r, s, now := blockFixture(t)
	parent, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	grant := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(bytes.TrimSuffix(parent, []byte("\n"))),
		Scope: strings.Repeat("a", 64), Revision: 7, ValidFrom: now, ValidUntil: now.Add(30*time.Second + time.Millisecond),
		ReadAddress: true, ReadReason: true, ReadControl: true}
	golden, err := os.ReadFile("../../../../../testdata/contracts/v5-block-detail.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ProjectBlockDetail(r, grant, now)
	if err != nil || !bytes.Equal(append(raw, '\n'), golden) {
		t.Fatalf("shared projection changed %s %v", raw, err)
	}
	for _, change := range []func(*BlockDisclosure){
		func(g *BlockDisclosure) { g.ReadAddress = false },
		func(g *BlockDisclosure) { g.ReadReason = false },
		func(g *BlockDisclosure) { g.ReadControl = false },
		func(g *BlockDisclosure) { g.ValidFrom = now.Add(time.Nanosecond) },
		func(g *BlockDisclosure) { g.ValidUntil = now.Add(time.Millisecond) },
		func(g *BlockDisclosure) { g.ValidUntil = now.Add(91 * time.Second) },
		func(g *BlockDisclosure) { g.InvestigationSHA256 = [32]byte{} },
		func(g *BlockDisclosure) { g.Selection.Pins.Control[0] ^= 1 },
		func(g *BlockDisclosure) { g.Scope = strings.Repeat("0", 64) },
		func(g *BlockDisclosure) { g.Revision = 0 },
		func(g *BlockDisclosure) { g.Selection.MaxAge = 12 * time.Second },
	} {
		g := grant
		change(&g)
		if b, err := ProjectBlockDetail(r, g, now); err == nil || b != nil {
			t.Fatal("unapproved detail")
		}
	}
	grant.ValidUntil = now.Add(80 * time.Second)
	if b, err := ProjectBlockDetail(r, grant, now); err != nil || !bytes.Equal(b, bytes.Replace(raw, []byte(`"Until":1767225650`), []byte(`"Until":1767225668`), 1)) {
		t.Fatal("control lifetime was not applied", err)
	}
	if b, err := ProjectBlockDetail(r, grant, now.Add(48*time.Second)); err == nil || b != nil {
		t.Fatal("reused expired evidence")
	}
}
