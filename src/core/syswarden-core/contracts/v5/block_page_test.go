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
