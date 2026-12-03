//go:build linux

package system

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"testing"
)

func TestNativeDEBFeedPreservation(t *testing.T) {
	const nativeStandardFeedPath = nativeFeedDirectory + "/syswarden_threatintel.ipv4"
	host := nativeOpenRCObserver{t.TempDir(), systemTestUID(t), systemTestGID(t)}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	var rows strings.Builder
	for i := range 85_000 {
		fmt.Fprintf(&rows, "11.%d.%d.%d/32\n", i>>16, (i>>8)&255, i&255)
	}
	content := rows.String()
	if len(content) <= 1<<20 || len(content) > MaximumGeneratedFeedBytes {
		t.Fatal("fixture must exceed the generic limit within the feed publication limit")
	}
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	snapshot := path.Join(path.Dir(nativeStandardFeedPath), "."+path.Base(nativeStandardFeedPath)+".syswarden-snapshot-"+digest)
	write := func(name, body string, mark bool) {
		t.Helper()
		nativeOpenRCWrite(t, host, name, body, 0600)
		if mark {
			file, err := root.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(MarkCreatedFeedArtifact(file, path.Base(name), []byte(body)), file.Close()); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(nativeStandardFeedPath, content, true)
	write(snapshot, content, true)
	const small = "etc/syswarden/lists/syswarden_threatintel.ipv4.provenance.json"
	write(small, "{}\n", false)

	newReader := func() *nativeOpenRCRead {
		return &nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	}
	remaining := nativeOpenRCInventoryLimit
	if err := captureNativeActiveTree(t.Context(), newReader(), "etc/syswarden", 0, &remaining); err == nil {
		t.Fatal("generic administrator inventory accepted the oversized file")
	}

	reader := newReader()
	feed := &nativeDEBFeedObservation{reader: reader}
	remaining = nativeOpenRCInventoryLimit
	if err := captureNativeActiveTreeFiles(t.Context(), reader, "etc/syswarden", 0, &remaining, feed.observe); err != nil {
		t.Fatal(err)
	}
	if feed.ipv4.bytes != 2*int64(len(content)) || feed.ipv4.snapshots != 1 || reader.bytes != 3 ||
		reader.proofs[small].content != "{}\n" || reader.proofs[nativeStandardFeedPath].contentSHA256 != digest ||
		reader.proofs[snapshot].contentSHA256 != digest {
		t.Fatal("the complete active feed, snapshot and adjacent files were not accounted separately")
	}
	got, err := activationOpenRCProofDigest(reader.proofs)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{nativeStandardFeedPath, snapshot} {
		proof := reader.proofs[name]
		reader.proofs[name] = nativeOpenRCProof{identity: proof.identity, content: content}
	}
	want, err := activationOpenRCProofDigest(reader.proofs)
	if err != nil || got != want {
		t.Fatal("streamed observation differs from the original full-byte fingerprint", err)
	}

	t.Run("only-identified-data", func(t *testing.T) {
		unrelated := "etc/syswarden/lists/administrator.ipv4"
		write(unrelated, content, false)
		unmarked := nativeFeedDirectory + "/syswarden_threatintel.ipv6"
		write(unmarked, content, false)
		if err := feed.observe(t.Context(), unmarked); err == nil {
			t.Fatal("large unmarked file at a recognized feed path accepted")
		}
		const operator = "2606:4700:1::/64\n"
		write(unmarked, operator, false)
		unowned := &nativeDEBFeedObservation{reader: newReader()}
		if err := unowned.observe(t.Context(), unmarked); err != nil {
			t.Fatal(err)
		}
		if unowned.reader.proofs[unmarked].content != operator || unowned.reader.bytes != int64(len(operator)) || unowned.ipv6.bytes != 0 {
			t.Fatal("unmarked small administrator file left its original read budget")
		}
		if err := feed.observe(t.Context(), unrelated); err == nil {
			t.Fatal("large neighboring administrator file accepted")
		}
		wrong := path.Join(path.Dir(snapshot), "."+path.Base(nativeStandardFeedPath)+".syswarden-snapshot-"+strings.Repeat("0", 64))
		write(wrong, content, true)
		if err := feed.observe(t.Context(), wrong); err == nil {
			t.Fatal("snapshot whose content differs from the digest in its name accepted")
		}
	})

	t.Run("bounded-every-pass", func(t *testing.T) {
		limited := &nativeDEBFeedObservation{reader: newReader(), ipv4: nativeFeedReadBudget{bytes: 2 * MaximumGeneratedFeedBytes, snapshots: 2}}
		if err := limited.observe(t.Context(), snapshot); err != nil {
			t.Fatal("a third valid generation within publisher bounds was refused", err)
		}
		limited.ipv4 = nativeFeedReadBudget{bytes: maximumNativeFeedFamilyBytes - int64(len(content)) + 1}
		if err := limited.observe(t.Context(), nativeStandardFeedPath); err == nil {
			t.Fatal("aggregate feed byte limit ignored")
		}
		limited.ipv4 = nativeFeedReadBudget{snapshots: MaximumGeneratedFeedSnapshots}
		if err := limited.observe(t.Context(), snapshot); err == nil {
			t.Fatal("snapshot count limit ignored")
		}
	})

	t.Run("several-small-published-generations", func(t *testing.T) {
		observed := &nativeDEBFeedObservation{reader: newReader()}
		remainder := content
		for range 6 {
			// Each generation is a distinct, ordered prefix of the original CIDR inventory.
			index := strings.LastIndexByte(remainder[:(800<<10)+1], '\n')
			text := remainder[:index+1]
			sum := sha256.Sum256([]byte(text))
			name := path.Join(nativeFeedDirectory, ".syswarden_threatintel.ipv4.syswarden-snapshot-"+hex.EncodeToString(sum[:]))
			write(name, text, true)
			if err := observed.observe(t.Context(), name); err != nil {
				t.Fatal(err)
			}
			remainder = remainder[strings.IndexByte(remainder, '\n')+1:]
		}
		if observed.ipv4.bytes <= 4<<20 || observed.ipv4.snapshots != 6 || observed.reader.bytes != 0 {
			t.Fatal("verified small generations consumed the limited generic inventory")
		}
	})
	t.Run("custom-IPv6-with-independent-family-budget", func(t *testing.T) {
		const name = nativeFeedDirectory + "/syswarden_threatintel.ipv6"
		var addresses strings.Builder
		for i := range 70_000 {
			fmt.Fprintf(&addresses, "2606:4700:%x:%x::/64\n", i>>16, i&65535)
		}
		text := addresses.String()
		if len(text) <= 1<<20 {
			t.Fatal("IPv6 fixture must exercise the extended read")
		}
		digest := sha256.Sum256([]byte(text))
		generation := path.Join(nativeFeedDirectory, "."+path.Base(name)+".syswarden-snapshot-"+hex.EncodeToString(digest[:]))
		write(name, text, true)
		write(generation, text, true)
		observed := &nativeDEBFeedObservation{reader: newReader(), ipv4: nativeFeedReadBudget{bytes: maximumNativeFeedFamilyBytes, snapshots: MaximumGeneratedFeedSnapshots}}
		if err := observed.observe(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		if err := observed.observe(t.Context(), generation); err != nil {
			t.Fatal(err)
		}
		if observed.ipv6.bytes != 2*int64(len(text)) || observed.ipv6.snapshots != 1 {
			t.Fatal("IPv6 publisher inventory did not use its own budget")
		}
	})
	t.Run("changed-producer-bytes", func(t *testing.T) {
		write(nativeStandardFeedPath, content+"11.2.0.0/32\n", false)
		if err := feed.observe(t.Context(), nativeStandardFeedPath); err == nil {
			t.Fatal("changed data retaining an old producer mark accepted")
		}
	})
}
