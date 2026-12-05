//go:build linux

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeUpdateDPKGPolicyRejectsUnreviewedExecutionAndPayloadOptions(t *testing.T) {
	for _, raw := range []string{"", "# Default policy\nno-debsig\nlog /var/log/dpkg.log\n", "\tlog = /var/log/dpkg.log\n"} {
		if err := validateNativeUpdateDPKGOptions([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{
		"pre-invoke=/usr/local/bin/unreviewed\n", "post-invoke /usr/local/bin/unreviewed\n",
		"path-exclude /usr/share/doc/*\n", "path-include /opt/syswarden/*\n",
		"force-unsafe-io\n", "force-depends\n", "no-triggers\n", "no-act\n",
		"root=/other\n", "admindir /other\n", "instdir /other\n", "log /etc/ssh/sshd_config\n",
		"log=/var/log/dpkg.log\npost-invoke=touch /tmp/effect\n", "no-debsig\x00\n",
		"log=/var/log/dpkg.log\r\n", "no-debsig=unknown\n", "unknown-option\n", strings.Repeat("#", (64<<10)+1),
	} {
		if err := validateNativeUpdateDPKGOptions([]byte(raw)); err == nil {
			t.Fatalf("unreviewed dpkg option admitted: %q", raw[:min(len(raw), 80)])
		}
	}
}

func TestNativeUpdateDPKGPolicyReadsActualFragmentsWithoutFollowingAliases(t *testing.T) {
	for _, kind := range []string{"default", "missing", "admission", "admission-mode", "admission-alias", "fragment", "hidden-fragment", "link", "directory", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host, _, _ := activationOpenRCFixture(t)
			if kind != "missing" {
				nativeOpenRCWrite(t, host, "etc/dpkg/dpkg.cfg", "no-debsig\nlog /var/log/dpkg.log\n", 0644)
			}
			switch kind {
			case "admission", "admission-mode", "admission-alias":
				nativeOpenRCWrite(t, host, nativeRemovalAdmissionPath, nativeRemovalAdmissionConfiguration, 0644)
				name := filepath.Join(host.root, nativeRemovalAdmissionPath)
				if kind == "admission-mode" {
					if err := os.Chmod(name, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "admission-alias" {
					if err := os.Link(name, filepath.Join(host.root, "aliased-policy")); err != nil {
						t.Fatal(err)
					}
				}
			case "fragment", "hidden-fragment":
				name := "policy"
				if kind == "hidden-fragment" {
					name = ".policy"
				}
				nativeOpenRCWrite(t, host, "etc/dpkg/dpkg.cfg.d/"+name, "post-invoke=/tmp/unreviewed\n", 0644)
			case "link":
				nativeOpenRCWrite(t, host, "etc/dpkg/target", "no-debsig\n", 0644)
				nativeOpenRCLink(t, host, "etc/dpkg/dpkg.cfg.d/policy", "../target")
			case "directory":
				if err := os.MkdirAll(filepath.Join(host.root, "etc/dpkg/dpkg.cfg.d/policy"), 0700); err != nil {
					t.Fatal(err)
				}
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
			ctx := t.Context()
			if kind == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			archive := nativeUpdateArchive{}
			if strings.HasPrefix(kind, "admission") {
				archive = nativeUpdateAdmissionFixture().Candidate.Archive
			}
			err = attestNativeUpdateDPKGReader(ctx, reader, func(raw []byte) error { return attestNativeDPKGArchivePolicy(archive, raw) })
			if (err == nil) != (kind == "default" || kind == "missing" || kind == "admission") {
				t.Fatal("wrong dpkg policy admission", err)
			}
		})
	}
}
