//go:build linux

package system

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path"
	"strings"
	"testing"

	"syswarden-cli/pkg/nftpublication"
)

func TestNativeDEBPublishedNFTPreservation(t *testing.T) {
	const operator = "\tchain operator {}\n"
	const source = "etc/syswarden/syswarden.nft"
	receipt := path.Join(path.Dir(source), nftpublication.ReceiptName)
	// Harmless nft comments extend a valid persistent source beyond the generic limit.
	body := "table inet syswarden {\n" + operator + "}\n" + strings.Repeat("# preserved policy observation\n", 40000)
	if len(body) <= 1<<20 {
		t.Fatal("source does not exercise the publisher budget")
	}
	hash := sha256.Sum256([]byte(body))
	digest := hex.EncodeToString(hash[:])
	raw, err := nftpublication.Prepare([]byte(body), &nftpublication.Generation{OperatorChain: operator}, "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		body           string
		receipt        []byte
		mode           os.FileMode
		success, bound bool
	}{
		{"published", body, raw, 0600, true, true},
		{"unmarked", body, nil, 0600, false, false},
		{"changed-source", body + "# changed\n", raw, 0600, false, false},
		{"noncanonical-receipt", body, append(bytes.Clone(raw), '\n'), 0600, false, false},
		{"different-source-digest", body, bytes.Replace(raw, []byte(digest), []byte(strings.Repeat("0", 64)), 1), 0600, false, false},
		{"wrong-receipt-permissions", body, raw, 0644, false, false},
		{"small-operator-policy", "# independent\n", raw, 0600, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := nativeOpenRCObserver{t.TempDir(), systemTestUID(t), systemTestGID(t)}
			nativeOpenRCWrite(t, host, source, tc.body, 0600)
			if tc.receipt != nil {
				nativeOpenRCWrite(t, host, receipt, string(tc.receipt), tc.mode)
			}
			root, err := os.OpenRoot(host.root)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			reader := &nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
			capture := &nativeDEBFeedObservation{reader: reader}
			remaining := nativeOpenRCInventoryLimit
			err = captureNativeActiveTreeFiles(t.Context(), reader, "etc/syswarden", 0, &remaining, capture.observeAdministratorFile)
			if (err == nil) != tc.success {
				t.Fatalf("preservation returned %v", err)
			}
			if err != nil {
				return
			}
			proof := reader.proofs[source]
			if tc.bound {
				if proof.contentSHA256 != digest || proof.content != "" || reader.bytes != int64(len(raw)) {
					t.Fatal("published bytes did not use their independent bounded read")
				}
				got, err := activationOpenRCProofDigest(reader.proofs)
				if err != nil {
					t.Fatal(err)
				}
				reader.proofs[source] = nativeOpenRCProof{identity: proof.identity, content: tc.body}
				old, err := activationOpenRCProofDigest(reader.proofs)
				if err != nil || old != got {
					t.Fatal("published observation changed the historical fingerprint", err)
				}
			} else if proof.contentSHA256 != "" || proof.content != tc.body || reader.bytes != int64(len(tc.receipt)+len(tc.body)) {
				t.Fatal("unbound administrator policy did not retain the generic byte budget")
			}
		})
	}
}
