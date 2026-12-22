//go:build linux && amd64

package incident

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func checkIntegrityPair(t *testing.T, examples [2]proofExample) {
	t.Helper()
	var points [2]IntegrityPoint
	grant := IntegrityPairGrant{AllowComparison: true}
	for i, e := range examples {
		points[i] = IntegrityPoint{Publication: e.publication, Proof: bytes.Clone(e.wire), Trust: e.trust}
		grant.Pages[i] = e.pageGrant()
	}
	now := grant.Pages[1].Permit.Now
	grant.Pages[0].Permit.Now = now
	grant.Pages[0].ValidUntil = now.Unix() + 9
	calls := 0
	pair, err := CompareIntegrityPoints(points, func() (IntegrityPairGrant, error) { calls++; return grant, nil })
	if err != nil || calls < 3 || pair.Until != now.Unix()+9 || pair.Earlier.Sequence != 10 || pair.Later.Sequence != 11 ||
		pair.Earlier.Changed != 0 || pair.Later.Content != 1 || pair.Earlier.Incomplete != 2 || pair.Later.Overflow != 1 {
		t.Fatal("wrong signed comparison", err)
	}
	for _, v := range []any{pair, grant, points[0]} {
		if b, e := json.Marshal(v); e != nil || string(b) != "{}" {
			t.Fatal("private pair serialized")
		}
	}
	for _, test := range []string{"order", "same", "independent pages only", "other viewer", "other baseline", "other journal", "expired", "clock", "revoked", "proof changed", "file evidence changed"} {
		t.Run(test, func(t *testing.T) {
			in, g := points, grant
			in[0].Proof = bytes.Clone(in[0].Proof)
			switch test {
			case "order":
				in[0], in[1] = in[1], in[0]
				g.Pages[0], g.Pages[1] = g.Pages[1], g.Pages[0]
			case "same":
				in[1], g.Pages[1] = in[0], g.Pages[0]
			case "independent pages only":
				g.AllowComparison = false
			case "other viewer":
				g.Pages[1].ScopeSHA256 = proofSHA256([]byte("other"))
			case "other baseline":
				g.Pages[1].Permit.Expected.BaselineSHA256 = proofSHA256([]byte("other"))
			case "other journal":
				g.Pages[1].Permit.Expected.JournalSHA256 = proofSHA256([]byte("other"))
			}
			count := 0
			got, err := CompareIntegrityPoints(in, func() (IntegrityPairGrant, error) {
				count++
				if count == calls {
					switch test {
					case "expired", "clock":
						delta := 9 * time.Second
						if test == "clock" {
							delta = -time.Second
						}
						for i := range g.Pages {
							g.Pages[i].Permit.Now = now.Add(delta)
						}
					case "revoked":
						g.AllowComparison = false
					case "proof changed":
						in[0].Proof[0] ^= 1
					case "file evidence changed":
						b := in[0].Publication.Evidence.Approval.Document
						b[0] ^= 1
						t.Cleanup(func() { b[0] ^= 1 })
					}
				}
				return g, nil
			})
			if err != ErrIntegrityRead || got != (IntegrityPair{}) {
				t.Fatal("partial or unauthorized comparison returned")
			}
		})
	}
}
