package investigation

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestIntegrityLinesGolden(t *testing.T) {
	for _, tc := range []struct{ name, digest string }{
		{"integrity-review", "5ac6ee6aea8510e2441bac85a56425d77ba8bf97eb18d1e1dde056023fc49d9f"},
		{"integrity-missing", "7787a60bc8ea0d671cc54600c779588edd77bf3c11fe06bf93eb8537a9bd3883"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const dir = "../../../syswarden-core/incident/testdata/"
			raw, err := os.ReadFile(dir + tc.name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(dir + tc.name + ".txt")
			if err != nil {
				t.Fatal(err)
			}
			// Pin the synthetic contract independently of the bytes being rendered.
			seed, err := hex.DecodeString(tc.digest)
			if err != nil || len(seed) != sha256.Size {
				t.Fatal("invalid fixture digest")
			}
			pin := [sha256.Size]byte(seed)
			got, err := IntegrityLines(raw, pin)
			if err != nil || len(got) != 9 || strings.Join(got, "\n")+"\n" != string(want) {
				t.Fatal("review differs from the shared core fixture")
			}
			pin[0] ^= 1
			for _, wrong := range [][32]byte{{}, pin} {
				if got, err := IntegrityLines(raw, wrong); err == nil || got != nil {
					t.Fatal("review disclosed without the expected pin")
				}
			}
		})
	}
}

func TestIntegrityLinesFrame(t *testing.T) {
	const prefix = `{"schema":"syswarden.integrity-review.v1","lines":[`
	start := prefix + strings.Repeat(`"a",`, 8)
	valid := start + `"Aa0 ._=/:-` + strings.Repeat("x", 86) + `"]}`
	if _, err := IntegrityLines([]byte(valid), sha256.Sum256([]byte(valid))); err != nil {
		t.Fatal("valid line lengths or punctuation refused")
	}
	for name, input := range map[string]string{
		"empty":              "",
		"oversize":           strings.Repeat(" ", 2049),
		"version":            strings.Replace(valid, ".v1", ".v2", 1),
		"unknown field":      strings.Replace(valid, "{", `{"extra":1,`, 1),
		"duplicate field":    strings.Replace(valid, "{", `{"lines":[],`, 1),
		"case alias":         strings.Replace(valid, "lines", "Lines", 1),
		"trailing newline":   valid + "\n",
		"alternate encoding": start + `"\u0061"]}`,
		"too few lines":      prefix + strings.Repeat(`"a",`, 7) + `"a"]}`,
		"too many lines":     start + `"a","a"]}`,
		"empty line":         start + `""]}`,
		"long line":          start + `"` + strings.Repeat("x", 97) + `"]}`,
		"markup":             start + `"[red]"]}`,
		"line break":         start + `"a\nb"]}`,
		"escape":             start + `"\u001b"]}`,
		"non-ASCII":          start + `"\u00e9"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(input)
			if got, err := IntegrityLines(raw, sha256.Sum256(raw)); err == nil || got != nil {
				t.Fatal("invalid review returned data or succeeded")
			}
		})
	}
}
