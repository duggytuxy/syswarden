package alertview

import (
	"bytes"
	"crypto/sha256"
	"os"
	"testing"
	"time"
)

func TestDeclaredFleetChecksAllInputsAndBothPermissions(t *testing.T) {
	raw, err := os.ReadFile("../../../../testdata/contracts/v5-enforcement-declared.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSpace(raw)
	now := time.Unix(1_800_000_000, 0)
	c, f, in := topologySelection(t, 3, now)
	for i := range 2 {
		in[i].Wire = bytes.Clone(raw)
		c.Pins[i].Digest = sha256.Sum256(raw)
		c.Pins[i].EarliestUnixMS = now.UnixMilli() - int64(i)*30000
	}
	for _, permissions := range [][2]bool{{false, false}, {false, true}, {true, false}} {
		c.IncludeForward, c.IncludeDeclared = permissions[0], permissions[1]
		if p, err := ProjectDeclared(c, f, in); err != ErrUnavailable || p.Rows != nil {
			t.Fatal("partial permission released rows")
		}
	}
	c.IncludeForward, c.IncludeDeclared = true, true
	p, err := ProjectDeclared(c, f, in)
	if err != nil || len(p.Rows) != 3 || p.Rows[0].Declared != "matched" || p.Rows[0].Forward != "mismatch" || p.Rows[1].Declared != "stale" || p.Rows[2].Declared != "unknown" {
		t.Fatal("independent outcomes", p, err)
	}
	in[1].Wire[0] = '!'
	if p, err := ProjectDeclared(c, f, in); err != ErrInvalidView || p.Rows != nil {
		t.Fatal("stale substituted row released partial page")
	}
	c.Pins[1].Digest = sha256.Sum256(in[1].Wire)
	if p, err := ProjectDeclared(c, f, in); err != ErrInvalidView || p.Rows != nil {
		t.Fatal("malformed pinned receipt released partial page")
	}
}
