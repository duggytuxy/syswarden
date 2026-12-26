package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlockDeliveryRechecksDeadlineAndSelection(t *testing.T) {
	page, err := os.ReadFile("../../../../../testdata/contracts/v5-block-page.json")
	if err != nil {
		t.Fatal(err)
	}
	data, grant := checkedSample(t, bytes.TrimSuffix(page, []byte("\n")), "syswarden.block-page-grant.v1", "d0649eab1a8ff53e61aae951a041aba555976e48ed1b0d3884e598eb30cf9623")
	grant.Selection = "5bef77583c4ca0d37cb595e98561576c0f63fa839cf272967112c72899086bb5"
	for _, phase := range []string{"authorized", "deadline", "shortened", "scope", "revision", "detail", "duplicate", "delay", "backward", "mixed"} {
		t.Run(phase, func(t *testing.T) {
			raw, g := data, grant
			args := []string{"--trusted-fd=3", "--block"}
			switch phase {
			case "scope":
				g.Scope = strings.Repeat("c", 64)
			case "revision":
				g.Revision++
			case "detail":
				g.Selection = g.SHA256
			case "duplicate":
				raw = bytes.Replace(data, []byte("{"), []byte(`{"Until":1767225650,`), 1)
			case "shortened":
				raw = bytes.Replace(data, []byte("1767225650"), []byte("1767225649"), 1)
			case "mixed":
				args = append(args, "--coverage")
			}
			sum := sha256.Sum256(raw)
			g.SHA256 = hex.EncodeToString(sum[:])
			v, out := pageDelivery(t, raw, g)
			calls := 0
			at := time.Unix(1767225620, 0)
			v.now = func() time.Time {
				calls++
				if phase == "deadline" || phase == "delay" && calls == 2 {
					return at.Add(30 * time.Second)
				}
				if phase == "backward" && calls == 2 {
					return at.Add(-time.Nanosecond)
				}
				return at
			}
			ok := v.run(args, out)
			got := output(t, out)
			if phase == "authorized" {
				if !ok || calls != 2 || !strings.Contains(got, "Selected control only: effective") || !strings.Contains(got, "Current enforcement: unverified") || !strings.Contains(got, "192.0.2.10") || strings.Contains(got, grant.Scope) {
					t.Fatal(got)
				}
			} else if ok || got != "" {
				t.Fatal("published refused page")
			}
		})
	}
}
