package v5

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlockPageRequiresOneCurrentInvestigation(t *testing.T) {
	r, s, now := blockFixture(t)
	read := func(raw []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSuffix(raw, []byte("\n"))
	}
	frame := read(os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json"))
	g := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(frame), Scope: strings.Repeat("a", 64), Revision: 7,
		ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
	collected, expiry := now.Add(-8*time.Second), now.Add(50*time.Second)
	project := func(raw []byte) ([]byte, error) { return ProjectBlockPage(r, g, raw, now, collected, expiry) }
	if got, err := project(frame); err != nil || !bytes.Equal(got, read(os.ReadFile("../../../../../testdata/contracts/v5-block-page.json"))) {
		t.Fatal("wire mismatch", err)
	}
	for _, change := range []func(*Investigation){
		func(f *Investigation) { f.Rows = append(f.Rows, f.Rows[0]) },
		func(f *Investigation) { f.Revision++ },
		func(f *Investigation) { f.Rows[0].Collected++ },
		func(f *Investigation) { f.Rows[0].Epoch = "other" },
		func(f *Investigation) { f.Rows[0].Until++ },
		func(f *Investigation) { f.Rows[0].Clock = "unknown" },
		func(f *Investigation) { f.Rows[0].Head = strings.Repeat("0", 64) },
		func(f *Investigation) { f.Rows[0].Attempt = "other" },
		func(f *Investigation) { f.Rows[0].History = "pending" },
	} {
		var f Investigation
		if json.Unmarshal(frame, &f) != nil {
			t.Fatal("decode")
		}
		change(&f)
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		g.InvestigationSHA256 = sha256.Sum256(raw)
		if got, err := project(raw); err == nil || got != nil {
			t.Fatal("misbound page")
		}
	}
	g.InvestigationSHA256 = sha256.Sum256(frame)
	if got, err := project(append(bytes.Clone(frame), ' ')); err == nil || got != nil {
		t.Fatal("accepted changed parent")
	}
}

func TestBlockDeliveryBindsGrantToApprovedPage(t *testing.T) {
	r, s, now := blockFixture(t)
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	frame := bytes.TrimSpace(raw)
	g := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(frame), Scope: strings.Repeat("a", 64), Revision: 7,
		ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
	deliver := func() (BlockDelivery, error) {
		return ProjectBlockDelivery(r, g, frame, now, now.Add(-8*time.Second), now.Add(50*time.Second))
	}
	pair, err := deliver()
	if err != nil || pair.Until != g.ValidUntil.Unix() {
		t.Fatal("delivery interval", err)
	}
	const expected = `{"Schema":"syswarden.block-page-grant.v1","Scope":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Selection":"5bef77583c4ca0d37cb595e98561576c0f63fa839cf272967112c72899086bb5","Revision":7,"SHA256":"d0649eab1a8ff53e61aae951a041aba555976e48ed1b0d3884e598eb30cf9623"}`
	if string(pair.Grant) != expected {
		t.Fatal("terminal grant differs from the independent consumer fixture")
	}
	if wire, err := json.Marshal(pair); err != nil || string(wire) != "{}" {
		t.Fatal("delivery escaped via JSON")
	}
	g.ValidUntil = now.Add(12*time.Second + time.Millisecond)
	shorter, err := deliver()
	if err != nil || shorter.Until != now.Unix()+12 || bytes.Equal(shorter.Grant, pair.Grant) || bytes.Equal(shorter.Page, pair.Page) {
		t.Fatal("shortened approval did not change both documents", err)
	}
	g.ReadControl = false
	if denied, err := deliver(); err == nil || denied.Page != nil || denied.Grant != nil || denied.Until != 0 {
		t.Fatal("partial release")
	}
}
