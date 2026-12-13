package v5

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func exportFixture(t testing.TB) ([]byte, []byte, []byte, JournalExportContext) {
	t.Helper()
	data, _, _, end := journalFrames(t)
	cp := fixture(t, "checkpoint-two-events.json")
	sig, err := hex.DecodeString(string(fixture(t, "checkpoint-signature.hex")))
	if err != nil {
		t.Fatal(err)
	}
	return data, cp, sig, JournalExportContext{
		Source:       checkpointContext(),
		ExpectedNext: JournalCheckpointAnchor{Cursor: end, NextSequence: 2, PreviousSHA256: journalDigest(cp)},
		MaxBytes:     len(data), MaxFrames: 2,
	}
}

func TestJournalExportGoldenAndExactVerification(t *testing.T) {
	data, cp, sig, trust := exportFixture(t)
	got, err := RedactJournalSegment(data, cp, sig, trust)
	if err != nil || !bytes.Equal(got, fixture(t, "journal-export-two-events.json")) {
		t.Fatal("export differs from the independently encoded fixture", err)
	}
	if err = VerifyJournalExport(got, data, cp, sig, trust); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]byte{
		"empty": nil, "oversize": bytes.Repeat([]byte{' '}, MaxJournalExportBytes+1),
		"newline":     append(bytes.Clone(got), '\n'),
		"schema":      bytes.Replace(got, []byte(".v1"), []byte(".v2"), 1),
		"coverage":    bytes.Replace(got, []byte("unknown"), []byte("complete"), 1),
		"duplicate":   bytes.Replace(got, []byte("{"), []byte(`{"frames":"2",`), 1),
		"added field": bytes.Replace(got, []byte("{"), []byte(`{"event":"extra",`), 1),
		"count":       bytes.Replace(got, []byte(`"frames":"2"`), []byte(`"frames":"1"`), 1),
		"checkpoint":  bytes.Replace(got, []byte(journalDigest(cp)), bytes.Repeat([]byte{'0'}, 64), 1),
		"segment":     bytes.Replace(got, []byte(journalDigest(data)), bytes.Repeat([]byte{'0'}, 64), 1),
	} {
		if err = VerifyJournalExport(changed, data, cp, sig, trust); !errors.Is(err, ErrJournalExportMismatch) {
			t.Errorf("%s changed export accepted or misclassified: %v", name, err)
		}
	}
}

func TestJournalExportRejectsUnboundSources(t *testing.T) {
	for _, name := range []string{"prefix", "corrupt", "extra", "signature", "checkpoint", "key", "scope",
		"revoked", "previous", "next", "next-cursor", "next-digest", "signed-fork", "bytes", "frames"} {
		t.Run(name, func(t *testing.T) {
			data, cp, sig, trust := exportFixture(t)
			switch name {
			case "prefix":
				data = data[:len(data)-1]
			case "corrupt":
				data[0] ^= 1
			case "extra":
				data = append(data, 0)
			case "signature":
				sig[0] ^= 1
			case "checkpoint":
				cp = append(cp, '\n')
			case "key":
				trust.Source.Authority.PublicKey[0] ^= 1
			case "scope":
				trust.Source.Authority.Identity.Epoch = "another"
			case "revoked":
				trust.Source.Authority.FirstSequence++
			case "previous":
				trust.Source.Anchor.PreviousSHA256 = strings.Repeat("a", 64)
			case "next":
				trust.ExpectedNext.NextSequence++
			case "next-cursor":
				trust.ExpectedNext.Cursor.NextSequence++
			case "next-digest":
				trust.ExpectedNext.PreviousSHA256 = strings.Repeat("b", 64)
			case "signed-fork":
				fork := checkpointFor(t, trust.Source, data, trust.ExpectedNext.Cursor)
				fork.CheckpointID = "another.valid.statement"
				cp, sig = signedCheckpoint(t, fork, checkpointTestKey(0x42))
				if _, _, err := VerifyJournalCheckpoint(cp, sig, trust.Source); err != nil {
					t.Fatal("invalid fork fixture", err)
				}
			case "bytes":
				trust.MaxBytes--
			case "frames":
				trust.MaxFrames--
			}
			out, err := RedactJournalSegment(data, cp, sig, trust)
			if err == nil || out != nil {
				t.Fatal("unbound source returned an export")
			}
			if name == "signed-fork" && !errors.Is(err, ErrJournalExportAnchor) {
				t.Fatal("signed fork was not refused at the independent anchor")
			}
			if VerifyJournalExport(fixture(t, "journal-export-two-events.json"), data, cp, sig, trust) == nil {
				t.Fatal("trusted export bypassed source verification")
			}
		})
	}
}

func TestJournalExportDoesNotCopySourceFields(t *testing.T) {
	ctx := checkpointContext()
	const marker = "sensitive.fixture.only"
	ctx.Anchor.Cursor.JournalID = marker
	ctx.Authority.JournalID = marker
	ctx.Authority.KeyID = marker
	// A string shaped like a hash may itself contain sensitive input.
	ctx.Anchor.PreviousSHA256 = strings.Repeat("ba", 32)
	payload := bytes.ReplaceAll(fixture(t, "native-ip.json"), []byte("event.fixture.1"), []byte(marker))
	data, end, err := EncodeEventJournalFrame(payload, ctx.Anchor.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	statement := checkpointFor(t, ctx, data, end)
	statement.CheckpointID = marker
	key := checkpointTestKey(0x42)
	cp, sig := signedCheckpoint(t, statement, key)
	trust := JournalExportContext{Source: ctx, ExpectedNext: JournalCheckpointAnchor{
		Cursor: end, NextSequence: 2, PreviousSHA256: journalDigest(cp),
	}, MaxBytes: len(data), MaxFrames: 1}
	receipt, err := RedactJournalSegment(data, cp, sig, trust)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []string{marker, "fixture", "2026-", "connection_observed", "192.0.2.10",
		ctx.Anchor.PreviousSHA256, end.PreviousSHA256, hex.EncodeToString(sig), hex.EncodeToString(key.Seed()),
		hex.EncodeToString(ctx.Authority.PublicKey), journalDigest(payload)} {
		if bytes.Contains(receipt, []byte(hidden)) {
			t.Fatal("source material escaped the fixed export schema")
		}
	}
	if !bytes.Contains(receipt, []byte(`"upstream_coverage":"unknown"`)) {
		t.Fatal("segment authentication incorrectly implies complete capture")
	}
}
