//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCronRecoverySpoolReaderPreservesExactEvidence(t *testing.T) {
	for _, name := range []string{"debian", "alpine", "rpm"} {
		for _, content := range []string{"absent", "", "# administrator schedule\n17 4 * * * /usr/local/sbin/operator-job\n"} {
			t.Run(name+"/"+content, func(t *testing.T) {
				provider := activationCronTestProvider(name)
				root, file := activationCronTestRoot(t, provider)
				if content != "absent" {
					if err := os.WriteFile(file, []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
				owner := activationCronTestOwner(t, root)
				before := activationCronTree(t, root)
				calls := 0
				options, err := cronRecoveryOptionsAt(t.Context(), provider, func() error { calls++; return nil }, root, owner.Uid, owner.Gid)
				if err != nil {
					t.Fatal(err)
				}
				actual, present, err := options.ReadRootCrontab()
				if err != nil || present != (content != "absent") || (present && actual != content) {
					t.Fatal("incorrect retained crontab", present, err)
				}
				if err = options.AttestCronDProvider(); err != nil || calls != 1 {
					t.Fatal("provider revalidation omitted", calls, err)
				}
				if !reflect.DeepEqual(before, activationCronTree(t, root)) {
					t.Fatal("read-only scheduling review mutated files")
				}
			})
		}
	}
}

func TestCronRecoverySpoolReaderRejectsChangedAuthority(t *testing.T) {
	for _, kind := range []string{"replaced-file", "changed-bytes", "appeared-file", "replaced-spool", "context", "provider"} {
		t.Run(kind, func(t *testing.T) {
			provider := activationCronTestProvider("debian")
			root, file := activationCronTestRoot(t, provider)
			content := []byte("# independent operator job\n")
			if kind != "appeared-file" {
				if err := os.WriteFile(file, content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			owner := activationCronTestOwner(t, root)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			changed := false
			options, err := cronRecoveryOptionsAt(ctx, provider, func() error {
				if changed {
					return errors.New("provider changed")
				}
				return nil
			}, root, owner.Uid, owner.Gid)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "replaced-file":
				if err = os.Rename(file, file+".original"); err == nil {
					err = os.WriteFile(file, content, 0600)
				}
			case "changed-bytes":
				err = os.WriteFile(file, []byte("# new operator job\n"), 0600)
			case "appeared-file":
				err = os.WriteFile(file, content, 0600)
			case "replaced-spool":
				dir := filepath.Dir(file)
				if err = os.Rename(dir, dir+".original"); err == nil {
					err = os.Mkdir(dir, 0700)
				}
			case "context":
				cancel()
			case "provider":
				changed = true
			}
			if err != nil {
				t.Fatal(err)
			}
			before := activationCronTree(t, root)
			if kind == "provider" {
				err = options.AttestCronDProvider()
			} else {
				_, _, err = options.ReadRootCrontab()
			}
			if err == nil {
				t.Fatal("changed authority accepted")
			}
			if !reflect.DeepEqual(before, activationCronTree(t, root)) {
				t.Fatal("refusal mutated evidence")
			}
		})
	}
}
