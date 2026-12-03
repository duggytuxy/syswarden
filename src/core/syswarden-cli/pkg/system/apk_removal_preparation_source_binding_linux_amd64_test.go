//go:build linux && amd64

package system

import (
	"context"
	"strings"
	"testing"
	"time"
)

// This fixture has matching data bindings but no kernel source or native owners.
func apkPreparationSourceBindingDataFixture(t *testing.T) (*apkRemovalPreparationIntent, *apkRemovalConsumerCustody) {
	t.Helper()
	p, c, _ := apkPreparationApprovalDataFixture(t)
	s := p.source
	manifest, signature := []byte("manifest data only"), []byte("signature data only")
	p.record.ManifestSHA256, p.record.SignatureSHA256 = apkTransitionDigest(manifest), apkTransitionDigest(signature)
	s.creator, s.boot, s.selected = p.holder, p.record.BootID, p.record.Selected
	s.sourceIdentity.SHA256 = p.record.CLISHA256
	s.original = &authenticatedAPKCandidate{version: p.record.Version, manifest: manifest, signature: signature, artifact: updateArtifact{SHA256: p.record.ArchiveSHA256}}
	return p, c
}

func TestAPKPreparationSourceBindingsDoNotReplaceLiveSourceOrNativeChecks(t *testing.T) {
	p, c := apkPreparationSourceBindingDataFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := p.validateSourceBindings(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.validateSource(ctx); err == nil {
		t.Fatal("matching source data bypassed standalone complete source validation")
	}
	if err := p.validate(ctx, c); err == nil {
		t.Fatal("matching source data bypassed original native and source custody")
	}
	if p.claimed || p.consumers != nil || c.preparation != nil {
		t.Fatal("source validation created mutation authority")
	}
}

func TestAPKPreparationSourceBindingsRefuseChangedOriginalInputs(t *testing.T) {
	for _, kind := range []string{"nil", "copied", "failed", "nil-context", "missing-source", "holder", "expired", "record", "creator", "boot", "selected", "version", "source-image", "archive", "manifest", "signature", "missing-original"} {
		t.Run(kind, func(t *testing.T) {
			p, _ := apkPreparationSourceBindingDataFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			var checkCtx context.Context = ctx
			switch kind {
			case "nil":
				p = nil
			case "copied":
				p = &apkRemovalPreparationIntent{owner: p, record: p.record, source: p.source, holder: p.holder}
			case "failed":
				p.failed = true
			case "nil-context":
				checkCtx = nil
			case "missing-source":
				p.source = nil
			case "holder":
				p.holder.PID++
			case "expired":
				p.record.DeadlineBootNano = 1
			case "record":
				p.record.Challenge = "saved-record"
			case "creator":
				p.source.creator.Start++
			case "boot":
				p.source.boot = "11111111-1111-1111-1111-111111111111"
			case "selected":
				p.source.selected.PackageName = "syswarden"
			case "version":
				p.source.original.version = "v9.00.0"
			case "source-image":
				p.source.sourceIdentity.SHA256 = strings.Repeat("1", 64)
			case "archive":
				p.source.original.artifact.SHA256 = strings.Repeat("2", 64)
			case "manifest":
				p.source.original.manifest = []byte("changed manifest")
			case "signature":
				p.source.original.signature = []byte("changed signature")
			case "missing-original":
				p.source.original = nil
			}
			if err := p.validateSourceBindings(checkCtx); err == nil {
				t.Fatal("changed source binding was accepted")
			}
		})
	}
}
