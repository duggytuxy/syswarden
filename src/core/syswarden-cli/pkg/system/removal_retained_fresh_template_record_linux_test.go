//go:build linux

package system

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func freshTemplatePlanForRecordTest(t *testing.T) OperatorConfigurationRetentionPlan {
	t.Helper()
	makeFile := func(name string) LegacyLogRetentionFile {
		return LegacyLogRetentionFile{
			Path: "/etc/syswarden/config/modules/" + name + ".toml",
			Identity: LegacyLogRetentionIdentity{Inode: 2, Mode: syscall.S_IFREG | 0600,
				UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, // #nosec G115 -- Linux process credentials are uid_t and gid_t.
			SHA256: strings.Repeat("c", 64),
		}
	}
	template := makeFile("99-user")
	template.CreationProvenance = true
	return OperatorConfigurationRetentionPlan{
		Schema: freshTemplateRetentionSchema, Authority: operatorRetentionAuthority,
		Files: []LegacyLogRetentionFile{makeFile("00-core"), makeFile("zz-operator")},
		RetainedFreshTemplate: &RetainedFreshTemplateOrigin{File: template,
			UserFingerprint: strings.Repeat("a", 64), MasterFingerprint: strings.Repeat("b", 64)},
	}
}

func TestRetainedFreshTemplateRecordCanonicalAndSeparate(t *testing.T) {
	plan := freshTemplatePlanForRecordTest(t)
	wire, err := encodeRetainedFreshTemplatePlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRetainedFreshTemplatePlan(wire)
	if err != nil || !reflect.DeepEqual(decoded, plan) {
		t.Fatal("fresh template decision changed on readback", err)
	}
	if _, err := decodeOperatorConfigurationRetention(wire); err == nil {
		t.Fatal("operator-only reader accepted a compound decision")
	}
	for name, damaged := range map[string][]byte{
		"empty": nil, "extra bytes": append(bytes.Clone(wire), '\n'),
		"unknown field":       append([]byte(`{"unknown":true,`), wire[1:]...),
		"duplicate field":     append([]byte(`{"schema":"ignored",`), wire[1:]...),
		"incorrect authority": bytes.Replace(wire, []byte(operatorRetentionAuthority), []byte("retire-files"), 1),
		"missing inputs":      []byte(`{}`), "oversize": bytes.Repeat([]byte(" "), (64<<10)+1),
		"alternate encoding": bytes.Replace(wire, []byte("99-user.toml"), []byte(`99-user\u002etoml`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRetainedFreshTemplatePlan(damaged); err == nil {
				t.Fatal("noncanonical or invalid fresh template decision accepted")
			}
		})
	}
	plan.Files = nil
	zero, err := encodeRetainedFreshTemplatePlan(plan)
	if err != nil {
		t.Fatal("a fresh template alone is a bounded decision", err)
	}
	plan.Files = []LegacyLogRetentionFile{}
	empty, err := encodeRetainedFreshTemplatePlan(plan)
	if err != nil || !bytes.Equal(zero, empty) {
		t.Fatal("empty operator selections have two wire representations", err)
	}
	if _, err := decodeRetainedFreshTemplatePlan(empty); err != nil {
		t.Fatal(err)
	}
}

func TestRetainedFreshTemplateRecordScope(t *testing.T) {
	cases := map[string]func(*OperatorConfigurationRetentionPlan){
		"operator schema":     func(p *OperatorConfigurationRetentionPlan) { p.Schema = operatorRetentionSchema },
		"missing template":    func(p *OperatorConfigurationRetentionPlan) { p.RetainedFreshTemplate = nil },
		"other template path": func(p *OperatorConfigurationRetentionPlan) { p.RetainedFreshTemplate.File.Path = p.Files[0].Path },
		"changed mode": func(p *OperatorConfigurationRetentionPlan) {
			p.RetainedFreshTemplate.File.Identity.Mode = syscall.S_IFREG | 0644
		},
		"missing creation claim":  func(p *OperatorConfigurationRetentionPlan) { p.RetainedFreshTemplate.File.CreationProvenance = false },
		"operator creation claim": func(p *OperatorConfigurationRetentionPlan) { p.Files[0].CreationProvenance = true },
		"unexpected file type":    func(p *OperatorConfigurationRetentionPlan) { p.Files[0].Type = "symlink" },
		"missing fingerprint":     func(p *OperatorConfigurationRetentionPlan) { p.RetainedFreshTemplate.UserFingerprint = "" },
		"uppercase fingerprint": func(p *OperatorConfigurationRetentionPlan) {
			p.RetainedFreshTemplate.MasterFingerprint = strings.Repeat("B", 64)
		},
		"content digest": func(p *OperatorConfigurationRetentionPlan) {
			p.RetainedFreshTemplate.File.SHA256 = strings.Repeat("g", 64)
		},
		"duplicate template":      func(p *OperatorConfigurationRetentionPlan) { p.Files[0] = p.RetainedFreshTemplate.File },
		"unsorted":                func(p *OperatorConfigurationRetentionPlan) { p.Files[0], p.Files[1] = p.Files[1], p.Files[0] },
		"duplicate operator path": func(p *OperatorConfigurationRetentionPlan) { p.Files[1] = p.Files[0] },
		"oversized inventory": func(p *OperatorConfigurationRetentionPlan) {
			file := p.Files[0]
			p.Files = nil
			for i := 0; i < 128; i++ {
				file.Path = fmt.Sprintf("/etc/syswarden/config/modules/%03d.toml", i)
				p.Files = append(p.Files, file)
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p := freshTemplatePlanForRecordTest(t)
			change(&p)
			if _, err := encodeRetainedFreshTemplatePlan(p); err == nil {
				t.Fatal("invalid review produced a durable fresh template decision")
			}
		})
	}
}

func TestPersistedFreshTemplatePlanUsesOnlyItsBoundSibling(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "syswarden-retired-v1")
	records := filepath.Join(root, "operator-configuration")
	sibling := filepath.Join(root, freshTemplateRetentionDirectory)
	for _, dir := range []string{root, records, sibling} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	plan := freshTemplatePlanForRecordTest(t)
	wire, err := encodeRetainedFreshTemplatePlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(wire))
	name := digest + ".retention"
	if err := writeSystemTestFileAt(records, name, wire, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := persistedFreshTemplatePlan(records, digest); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("wrong record directory authorized the fresh template", err)
	}
	if err := writeSystemTestFileAt(sibling, name, wire, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := persistedFreshTemplatePlan(records, digest); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a missing operator projection could be reconstructed as a new decision", err)
	}
	projection, err := encodeOperatorConfigurationRetention(administratorProjection(plan))
	if err != nil {
		t.Fatal(err)
	}
	adminName := fmt.Sprintf("%x.retention", sha256.Sum256(projection))
	if err := writeSystemTestFileAt(records, adminName, append(bytes.Clone(projection), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := persistedFreshTemplatePlan(records, digest); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the damaged projection passed as an absent or acknowledged decision", err)
	}
	if err := writeSystemTestFileAt(records, adminName, projection, 0600); err != nil {
		t.Fatal(err)
	}
	read, err := persistedFreshTemplatePlan(records, digest)
	if err != nil || !reflect.DeepEqual(plan, read) {
		t.Fatal("exact private decision was not recovered", err)
	}
	for _, location := range []string{sibling, filepath.Join(root, "other")} {
		if _, err := persistedFreshTemplatePlan(location, digest); err == nil {
			t.Fatal("an unexpected decision location was accepted", location)
		}
	}
	if _, err := persistedFreshTemplatePlan(records, "../"+digest); err == nil {
		t.Fatal("noncanonical digest was accepted")
	}
	if err := writeSystemTestFileAt(sibling, name, append(bytes.Clone(wire), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := persistedFreshTemplatePlan(records, digest); err == nil {
		t.Fatal("a changed record was accepted under its former digest")
	}
}

func TestPersistedFreshTemplateAloneHasNoOperatorProjection(t *testing.T) {
	root := filepath.Join(t.TempDir(), "syswarden-retired-v1")
	sibling := filepath.Join(root, freshTemplateRetentionDirectory)
	if err := os.MkdirAll(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	plan := freshTemplatePlanForRecordTest(t)
	plan.Files = nil
	wire, err := encodeRetainedFreshTemplatePlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(wire))
	if err := writeSystemTestFileAt(sibling, digest+".retention", wire, 0600); err != nil {
		t.Fatal(err)
	}
	records := filepath.Join(root, "operator-configuration")
	restored, err := persistedFreshTemplatePlan(records, digest)
	if err != nil || len(restored.Files) != 0 || !restored.RetainedFreshTemplate.File.CreationProvenance {
		t.Fatal("template-only decision required an operator projection or lost its origin", err)
	}
	if _, err := os.Lstat(records); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("readback created an operator record", err)
	}
}
