package integrity

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

//go:embed testdata/approval-v1.json
var approvalVector []byte

//go:embed testdata/approval-v1.sig.hex
var approvalSignatureHex []byte

// This public synthetic seed has no operational authority. The wire fixtures
// were encoded independently and signed with OpenSSL using this same seed.
func fixtureKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x35}, ed25519.SeedSize))
}

func authorityFor(scope Scope, now time.Time) Authority {
	return Authority{
		Scope: scope, OperatorID: "review.fixture", KeyID: "key.fixture",
		PublicKey: fixtureKey().Public().(ed25519.PublicKey), FirstGeneration: 1, LastGeneration: 4,
		From: now.Add(-time.Hour), Until: now.Add(time.Hour),
	}
}

func goldenApproval(t *testing.T) ([]byte, []byte, Authority, Head, Head) {
	t.Helper()
	root := Root{Device: "7", Inode: "42", UID: "1000", GID: "1000", Mode: "448"}
	a := authorityFor(Scope{Identity: auditFixtureCursor().Identity, RootID: "scope.fixture", Root: root, Paths: []string{"example.conf"}}, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	start, err := InitialHead(a.Scope)
	if err != nil {
		t.Fatal(err)
	}
	doc := bytes.TrimSuffix(bytes.Clone(approvalVector), []byte("\n"))
	sig, err := hex.DecodeString(strings.TrimSpace(string(approvalSignatureHex)))
	if err != nil {
		t.Fatal(err)
	}
	end := Head{ScopeSHA256: start.ScopeSHA256, Generation: 1, RecordSHA256: "84a22cef3b026cac08068c02934fecdbbbb3036f429c05d9abd02c960adc4421"}
	return doc, sig, a, start, end
}

func TestIntegrityBaselineIndependentVector(t *testing.T) {
	doc, sig, a, start, end := goldenApproval(t)
	out, err := VerifyBaseline(doc, sig, a, start, end)
	if err != nil || out.Operation != "create" || out.Files[0].SHA256 != fingerprint([]byte("test\n")) || out.OperatorID != a.OperatorID {
		t.Fatal("independent approval failed verification", err)
	}
	msg, err := SigningMessage(doc)
	if err != nil || !bytes.Equal(msg, append([]byte("syswarden/integrity/approval/v1\x00"), doc...)) ||
		!bytes.Equal(sig, ed25519.Sign(fixtureKey(), msg)) {
		t.Fatal("approval domain or signature changed", err)
	}
	msg[len(msg)-1] ^= 1
	if !bytes.Equal(doc, bytes.TrimSpace(approvalVector)) {
		t.Fatal("message aliases review bytes")
	}
}

func TestIntegrityBaselineRejectsAmbiguousEncoding(t *testing.T) {
	doc, _, _, _, _ := goldenApproval(t)
	replace := func(before, after string) []byte {
		t.Helper()
		if !bytes.Contains(doc, []byte(before)) {
			t.Fatal("bad vector substitution")
		}
		return bytes.Replace(doc, []byte(before), []byte(after), 1)
	}
	for name, raw := range map[string][]byte{
		"empty": nil, "oversized": bytes.Repeat([]byte(" "), MaxBaselineBytes+1), "whitespace": append(bytes.Clone(doc), '\n'),
		"duplicate": replace("{", `{"operation":"create",`), "alias": replace("root_id", "Root_ID"),
		"escape": replace("example.conf", `\u0065xample.conf`), "unknown": replace("{", `{"package":"trusted",`),
		"version": replace(BaselineSchema, "syswarden.integrity-baseline.v2"),
		"action":  replace(`"create"`, `"replace"`), "traversal": replace("example.conf", "../example.conf"),
		"mode": replace(`"384"`, `"0384"`), "negative": replace(`"size":"5"`, `"size":"-1"`),
		"timestamp": replace("03:09:05Z", "03:09:06Z"), "challenge": replace(strings.Repeat("ab", 32), strings.Repeat("AB", 32)),
		"empty-generation": replace(`"generation":"1"`, `"generation":"0"`),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := SigningMessage(raw); err == nil || got != nil {
				t.Fatal("ambiguous request reached signer")
			}
		})
	}
}

func TestIntegrityBaselineRejectsWrongAuthorityAndHistory(t *testing.T) {
	for _, name := range []string{"operator", "key-id", "key", "short-key", "different-root", "selection", "membership", "revoked", "not-yet-valid", "wrong-generation", "exhausted", "genesis", "before", "after", "signature", "cross-domain", "signed-alternate"} {
		t.Run(name, func(t *testing.T) {
			doc, sig, a, start, end := goldenApproval(t)
			switch name {
			case "operator":
				a.OperatorID = "review.other"
			case "key-id":
				a.KeyID = "other"
			case "key":
				a.PublicKey[0] ^= 1
			case "short-key":
				a.PublicKey = a.PublicKey[:1]
			case "different-root":
				a.Scope.Root.Inode = "45"
			case "selection":
				a.Scope.Paths[0] = "other.conf"
			case "membership":
				a.Scope.Identity.Epoch = "later"
			case "revoked":
				a.Until = a.From.Add(time.Minute)
			case "not-yet-valid":
				a.From = a.Until.Add(-time.Minute)
			case "wrong-generation":
				a.FirstGeneration = 2
			case "exhausted":
				start.Generation = math.MaxUint64
			case "genesis":
				start = Head{}
			case "before":
				start.RecordSHA256 = strings.Repeat("0", 64)
			case "after":
				end.RecordSHA256 = strings.Repeat("0", 64)
			case "signature":
				sig[0] ^= 1
			case "cross-domain":
				sig = ed25519.Sign(fixtureKey(), doc)
			case "signed-alternate":
				d, err := DecodeStatement(doc)
				if err != nil {
					t.Fatal(err)
				}
				d.Files[0].UID = "1234"
				doc, err = json.Marshal(d)
				if err != nil {
					t.Fatal(err)
				}
				msg, err := SigningMessage(doc)
				if err != nil {
					t.Fatal(err)
				}
				sig = ed25519.Sign(fixtureKey(), msg)
			}
			got, err := VerifyBaseline(doc, sig, a, start, end)
			if err == nil || got.Files != nil || got.OperatorID != "" {
				t.Fatal("untrusted history returned a baseline")
			}
			if name == "signed-alternate" && !errors.Is(err, ErrHistory) {
				t.Fatal("alternate signed document escaped protected head check", err)
			}
		})
	}
}

func TestIntegrityBaselineRejectsMalformedFileSets(t *testing.T) {
	doc, _, _, _, _ := goldenApproval(t)
	for _, name := range []string{"duplicate-inode", "wrong-device", "invalid-uid", "size", "empty", "count", "odd-mode", "digest", "attrs", "path-order", "over-total"} {
		t.Run(name, func(t *testing.T) {
			d, err := DecodeStatement(doc)
			if err != nil {
				t.Fatal(err)
			}
			first := d.Files[0]
			switch name {
			case "duplicate-inode":
				other := first
				other.Path = "second"
				d.Files = append(d.Files, other)
			case "wrong-device":
				d.Files[0].Device = "4"
			case "invalid-uid":
				d.Files[0].UID = "4294967296"
			case "size":
				d.Files[0].Size = "1048577"
			case "empty":
				d.Files = nil
			case "count":
				d.Files = slices.Repeat([]File{first}, MaxFiles+1)
			case "odd-mode":
				d.Files[0].Mode = "4096"
			case "digest":
				d.Files[0].SHA256 = "bad"
			case "attrs":
				d.Files[0].XAttrsSHA256 = "bad"
			case "path-order":
				other := first
				other.Inode = "128"
				other.Path = "before"
				d.Files = append(d.Files, other)
			case "over-total":
				d.Files = nil
				for i := range 9 {
					f := first
					f.Size = "1048576"
					f.Inode = "1" + string(rune('0'+i))
					f.Path = "file" + string(rune('a'+i))
					d.Files = append(d.Files, f)
				}
			}
			if _, err := d.scope(); err == nil && name != "path-order" {
				t.Fatal("unbounded file set accepted")
			}
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = DecodeStatement(raw); err == nil {
				t.Fatal("invalid files accepted")
			}
		})
	}
}
