//go:build linux

package system

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func TestFreshAPKDirectEraseRecognizesOnlyTheSelectedSingleNativeTarget(t *testing.T) {
	for _, tc := range []struct{ args, want string }{
		{"apk del syswarden-base", "syswarden-base"},
		{"/sbin/apk del --purge syswarden", "syswarden"},
		{"apk --no-network --no-cache --repositories-file /dev/null del --purge syswarden-base", "syswarden-base"},
		{"apk --no-cache del -- syswarden-base", "syswarden-base"},
		{"apk del syswarden-base --purge", "syswarden-base"},
		{"apk add syswarden-base", ""}, {"apk del other", ""}, {"apk del syswarden-base other", ""},
		{"apk del syswarden-base syswarden", ""}, {"apk del syswarden-base=5.00.1-r0", ""},
		{"apk del --repositories-file syswarden-base", ""}, {"apk --root /private del syswarden", ""},
		{"apk del --rdepends syswarden-base", ""}, {"apk del -- --purge syswarden", ""},
		{"apk --no-network -- syswarden", ""}, {"apk fix syswarden", ""},
		{"busybox del syswarden-base", ""}, {"apk --repositories-file", ""}, {"apk del --purge", ""},
	} {
		t.Run(tc.args, func(t *testing.T) {
			if got := directAPKProductErase(strings.Fields(tc.args)); got != tc.want {
				t.Fatalf("selected %q, want %q", got, tc.want)
			}
		})
	}
}

func TestManagedFreshAPKEraseChecksOperatorRetentionBeforeCommit(t *testing.T) {
	host := managedAPKFreshFixture(t)
	if err := stageManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	if err := completeManagedAPKFixture(t, host, nil); err != nil {
		t.Fatal(err)
	}
	owner, err := inspectManagedAPKFixture(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := owner.close(); err != nil {
			t.Error(err)
		}
	}()
	database := filepath.Join(host, "lib/apk/db/installed")
	original := freshAPKAtomicRead(t, database)
	records, err := parseAPKLauncherRegistrations(original)
	if err != nil {
		t.Fatal(err)
	}
	admit := func() error {
		return owner.admitManagedFreshAPKErase(records, t.Context().Err)
	}
	if err := admit(); err != nil {
		t.Fatal("absent configuration", err)
	}
	directory := filepath.Join(host, "etc/syswarden/config")
	if err := config.EnsureDefaults(directory); err != nil {
		t.Fatal(err)
	}
	if err := admit(); err != nil {
		t.Fatal("pristine configuration", err)
	}
	user := filepath.Join(directory, "modules/99-user.toml")
	userBytes := []byte("# Administrator override\n[core]\nlog_level = \"warn\"\n")
	if err := writeSystemTestFileAt(directory, "modules/99-user.toml", userBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := admit(); err != nil {
		t.Fatal("supported user override", err)
	}
	core := filepath.Join(directory, "modules/00-core.toml")
	coreBytes := append(freshAPKAtomicRead(t, core), []byte("\n# Administrator customization\n")...)
	if err := writeSystemTestFileAt(directory, "modules/00-core.toml", coreBytes, 0600); err != nil {
		t.Fatal(err)
	}
	err = owner.admitManagedFreshAPKErase(records, func() error {
		t.Fatal("unreviewed configuration reached the final manager check")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "/modules/00-core.toml") {
		t.Fatal("missing refusal for the customized core module", err)
	}
	if _, err := os.Lstat(filepath.Join(host, operatorRetentionRecordsPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pre-commit created a retention decision", err)
	}
	if !bytes.Equal(freshAPKAtomicRead(t, database), original) || !bytes.Equal(freshAPKAtomicRead(t, core), coreBytes) || !bytes.Equal(freshAPKAtomicRead(t, user), userBytes) {
		t.Fatal("pre-commit changed the package database or administrator configuration")
	}
	plan, err := inspectOperatorConfigurationRetention(directory)
	if err != nil || len(plan.Files) != 2 || plan.Files[0].Path != "/etc/syswarden/config/modules/00-core.toml" || plan.Files[0].SHA256 != apkTransitionDigest(coreBytes) ||
		plan.Files[1].Path != "/etc/syswarden/config/modules/99-user.toml" || plan.Files[1].SHA256 != apkTransitionDigest(userBytes) {
		t.Fatal("unexpected administrator files in the review", plan, err)
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := applyOperatorConfigurationRetention(directory, filepath.Join(host, "var/backups"), digest, t.Context().Err); err != nil {
		t.Fatal(err)
	}
	if err := admit(); err != nil {
		t.Fatal("reviewed configuration", err)
	}
}
