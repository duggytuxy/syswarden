package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestChangelogHistoryResetIsSingleUseAndDigestBound(t *testing.T) {
	t.Parallel()
	base := validChangelog("v4.02.14")
	previous, _ := parseVersion("v4.02.14")
	next, _ := parseVersion("v4.03.0")
	digest := fmt.Sprintf("%x", sha256.Sum256(base))
	suffix := "Archived test changelog SHA-256: " + digest + "\n"
	candidate := []byte("# Release v4.03.0\n\n### CHANGED\n- Reset the public changelog after a sealed archive.\n\n---\n\n" + suffix)
	policy := changelogResetPolicy{From: previous.String(), To: next.String(), BaseSHA256: digest, ArchiveSuffix: suffix}
	if err := validateChangelogHistoryTransitionWithPolicy(base, candidate, previous, next, policy); err != nil {
		t.Fatalf("approved reset rejected: %v", err)
	}
	wrongBase := append([]byte(nil), base...)
	wrongBase = append(wrongBase, '\n')
	if err := validateChangelogHistoryTransitionWithPolicy(wrongBase, candidate, previous, next, policy); err == nil {
		t.Fatal("reset accepted a different baseline digest")
	}
	wrongSuffix := bytes.Replace(candidate, []byte(digest), []byte(strings.Repeat("0", 64)), 1)
	if err := validateChangelogHistoryTransitionWithPolicy(base, wrongSuffix, previous, next, policy); err == nil {
		t.Fatal("reset accepted a different archive suffix")
	}
	otherNext, _ := parseVersion("v4.04.0")
	if err := validateChangelogHistoryTransitionWithPolicy(base, candidate, previous, otherNext, policy); err == nil {
		t.Fatal("reset policy was reusable for another transition")
	}
}

func TestChangelogHistoryRewriteIsSingleUseAndDigestBound(t *testing.T) {
	t.Parallel()
	base := validChangelog("v4.03.2")
	history := bytes.Replace(base, []byte("Validate the version contract"), []byte("Seal the published release status"), 1)
	candidate := prependRelease("v4.03.3", history)
	previous, _ := parseVersion("v4.03.2")
	next, _ := parseVersion("v4.03.3")
	policy := changelogRewritePolicy{
		From:          previous.String(),
		To:            next.String(),
		BaseSHA256:    fmt.Sprintf("%x", sha256.Sum256(base)),
		HistorySHA256: fmt.Sprintf("%x", sha256.Sum256(history)),
	}
	validate := func(base, candidate []byte, previous, next Version) error {
		return validateChangelogHistoryTransitionWithPolicies(
			base,
			candidate,
			previous,
			next,
			changelogResetPolicy{},
			policy,
		)
	}
	if err := validate(base, candidate, previous, next); err != nil {
		t.Fatalf("approved rewrite rejected: %v", err)
	}

	wrongBase := append([]byte(nil), base...)
	wrongBase[0] ^= 1
	if err := validate(wrongBase, candidate, previous, next); err == nil {
		t.Fatal("rewrite accepted a different baseline digest")
	}

	wrongHistory := bytes.Replace(base, []byte("Validate the version contract"), []byte("Apply a different historical rewrite"), 1)
	wrongSuffix := prependRelease("v4.03.3", wrongHistory)
	if err := validate(base, wrongSuffix, previous, next); err == nil {
		t.Fatal("rewrite accepted a different historical suffix digest")
	}

	otherNext, _ := parseVersion("v4.03.4")
	if err := validate(base, candidate, previous, otherNext); err == nil {
		t.Fatal("rewrite policy was reusable for another transition")
	}
	otherPrevious, _ := parseVersion("v4.03.1")
	if err := validate(base, candidate, otherPrevious, next); err == nil {
		t.Fatal("rewrite policy was reusable from another baseline version")
	}

	mutatedCandidate := append([]byte(nil), candidate...)
	mutatedCandidate[len(mutatedCandidate)-2] ^= 1
	if err := validate(base, mutatedCandidate, previous, next); err == nil {
		t.Fatal("rewrite accepted a one-byte historical mutation")
	}
}

func TestChangelogFollowupExceptionIsSingleUseAndFullyBound(t *testing.T) {
	t.Parallel()
	base := validChangelog("v4.10.0")
	candidate := bytes.Replace(base, []byte("Validate the version contract"), []byte("Attest the native signing environment"), 1)
	version, _ := parseVersion("v4.10.0")
	const (
		commit  = "1111111111111111111111111111111111111111"
		parent  = "2222222222222222222222222222222222222222"
		subject = "Security : attest native signing environment protection (#157)"
	)
	policy := changelogFollowupPolicy{
		CommitSHA:       commit,
		ParentSHA:       parent,
		Version:         version.String(),
		Subject:         subject,
		BaseSHA256:      fmt.Sprintf("%x", sha256.Sum256(base)),
		CandidateSHA256: fmt.Sprintf("%x", sha256.Sum256(candidate)),
	}
	validate := func(policy changelogFollowupPolicy, commitSHA, parentSHA string, parentVersion, currentVersion Version, message string, before, after []byte) error {
		return validateChangelogFollowupException(policy, commitSHA, parentSHA, parentVersion, currentVersion, message, before, after)
	}
	if err := validate(policy, commit, parent, version, version, subject+"\n\nAudited body.\n", base, candidate); err != nil {
		t.Fatalf("exact follow-up rejected: %v", err)
	}

	otherVersion, _ := parseVersion("v4.10.1")
	mutatedBase := append([]byte(nil), base...)
	mutatedBase[len(mutatedBase)-1] ^= 1
	mutatedCandidate := append([]byte(nil), candidate...)
	mutatedCandidate[len(mutatedCandidate)-1] ^= 1
	tests := []struct {
		name           string
		policy         changelogFollowupPolicy
		commitSHA      string
		parentSHA      string
		parentVersion  Version
		currentVersion Version
		message        string
		base           []byte
		candidate      []byte
	}{
		{name: "different commit", policy: policy, commitSHA: strings.Repeat("3", 40), parentSHA: parent, parentVersion: version, currentVersion: version, message: subject, base: base, candidate: candidate},
		{name: "different parent", policy: policy, commitSHA: commit, parentSHA: strings.Repeat("3", 40), parentVersion: version, currentVersion: version, message: subject, base: base, candidate: candidate},
		{name: "different parent version", policy: policy, commitSHA: commit, parentSHA: parent, parentVersion: otherVersion, currentVersion: version, message: subject, base: base, candidate: candidate},
		{name: "different current version", policy: policy, commitSHA: commit, parentSHA: parent, parentVersion: version, currentVersion: otherVersion, message: subject, base: base, candidate: candidate},
		{name: "different subject", policy: policy, commitSHA: commit, parentSHA: parent, parentVersion: version, currentVersion: version, message: subject + " ", base: base, candidate: candidate},
		{name: "different baseline bytes", policy: policy, commitSHA: commit, parentSHA: parent, parentVersion: version, currentVersion: version, message: subject, base: mutatedBase, candidate: candidate},
		{name: "different candidate bytes", policy: policy, commitSHA: commit, parentSHA: parent, parentVersion: version, currentVersion: version, message: subject, base: base, candidate: mutatedCandidate},
		{name: "unchanged changelog", policy: policy, commitSHA: commit, parentSHA: parent, parentVersion: version, currentVersion: version, message: subject, base: base, candidate: base},
	}
	malformedPolicy := policy
	malformedPolicy.CommitSHA = "HEAD"
	tests = append(tests, struct {
		name           string
		policy         changelogFollowupPolicy
		commitSHA      string
		parentSHA      string
		parentVersion  Version
		currentVersion Version
		message        string
		base           []byte
		candidate      []byte
	}{name: "malformed policy identity", policy: malformedPolicy, commitSHA: commit, parentSHA: parent, parentVersion: version, currentVersion: version, message: subject, base: base, candidate: candidate})

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := validate(test.policy, test.commitSHA, test.parentSHA, test.parentVersion, test.currentVersion, test.message, test.base, test.candidate); err == nil {
				t.Fatal("mutated follow-up was accepted")
			}
		})
	}
}

func TestApprovedChangelogFollowupRemainsBoundToPR157(t *testing.T) {
	t.Parallel()
	want := changelogFollowupPolicy{
		CommitSHA:       "41471a95dd7dc50173aed849126ba4a7e62563aa",
		ParentSHA:       "44e43fa4186ebbf4dfd1b281b17c4d0c55f426dc",
		Version:         "v4.10.0",
		Subject:         "Security : attest native signing environment protection (#157)",
		BaseSHA256:      "04102be314ebbbbd06073caf86dc3cda7d690defbf0b8f014ad7714dc6c4b73c",
		CandidateSHA256: "7aafe544ad7f6a9ec678fc722992f83f0088632ff7dd0c33bbf54ca4537f8902",
	}
	if approvedChangelogFollowup != want {
		t.Fatalf("approved PR157 follow-up policy = %#v, want %#v", approvedChangelogFollowup, want)
	}
}

func TestApprovedChangelogFollowupRemainsBoundToPR161(t *testing.T) {
	t.Parallel()
	want := changelogFollowupPolicy{
		CommitSHA:       "06aaf5cffd5892b228be71fc27a6ed50888c2687",
		ParentSHA:       "360e8189c812e26f47b1beffd3d5dc86d188a449",
		Version:         "v4.10.0",
		Subject:         "Fix : sign the exact APK control stream (#161)",
		BaseSHA256:      "7aafe544ad7f6a9ec678fc722992f83f0088632ff7dd0c33bbf54ca4537f8902",
		CandidateSHA256: "637597c8343dfcefb1562088ebd483a0c334529118be6e393a2cadea340ac281",
	}
	if approvedChangelogFollowupPR161 != want {
		t.Fatalf("approved PR161 follow-up policy = %#v, want %#v", approvedChangelogFollowupPR161, want)
	}
}

func TestApprovedChangelogFollowupRemainsBoundToPR167(t *testing.T) {
	t.Parallel()
	want := changelogFollowupPolicy{
		CommitSHA:       "95ab8d1ad185f6a6f7ad507bf194fbde9a6e28f0",
		ParentSHA:       "dd78da07ab0a20fd2e560403231740ba9ed396d7",
		Version:         "v4.10.0",
		Subject:         "Docs : record v4.10.0 lifecycle and telemetry corrections (#167)",
		BaseSHA256:      "637597c8343dfcefb1562088ebd483a0c334529118be6e393a2cadea340ac281",
		CandidateSHA256: "defc336ef48123c6ae936bda26b43a300c9a7b1ee2954f014468f44dd5d7f8d3",
	}
	if approvedChangelogFollowupPR167 != want {
		t.Fatalf("approved PR167 follow-up policy = %#v, want %#v", approvedChangelogFollowupPR167, want)
	}
	if len(approvedChangelogFollowups) != 3 ||
		approvedChangelogFollowups[0] != approvedChangelogFollowup ||
		approvedChangelogFollowups[1] != approvedChangelogFollowupPR161 ||
		approvedChangelogFollowups[2] != approvedChangelogFollowupPR167 {
		t.Fatalf("approved changelog follow-up inventory = %#v", approvedChangelogFollowups)
	}
}

func TestChangelogFollowupExceptionsSelectExactlyOneSealedIdentity(t *testing.T) {
	t.Parallel()
	base := validChangelog("v4.10.0")
	candidate := bytes.Replace(base, []byte("Validate the version contract"), []byte("Sign the exact APK control stream"), 1)
	version, _ := parseVersion("v4.10.0")
	target := changelogFollowupPolicy{
		CommitSHA:       strings.Repeat("3", 40),
		ParentSHA:       strings.Repeat("4", 40),
		Version:         version.String(),
		Subject:         "Fix : sign the exact APK control stream (#161)",
		BaseSHA256:      fmt.Sprintf("%x", sha256.Sum256(base)),
		CandidateSHA256: fmt.Sprintf("%x", sha256.Sum256(candidate)),
	}
	other := target
	other.CommitSHA = strings.Repeat("1", 40)
	other.ParentSHA = strings.Repeat("2", 40)
	other.Subject = "Security : attest native signing environment protection (#157)"

	validate := func(policies []changelogFollowupPolicy, commitSHA, parentSHA string) error {
		return validateChangelogFollowupExceptions(
			policies,
			commitSHA,
			parentSHA,
			version,
			version,
			target.Subject,
			base,
			candidate,
		)
	}
	if err := validate([]changelogFollowupPolicy{other, target}, target.CommitSHA, target.ParentSHA); err != nil {
		t.Fatalf("second exact sealed policy was rejected: %v", err)
	}
	if err := validate(nil, target.CommitSHA, target.ParentSHA); err == nil {
		t.Fatal("empty policy inventory was accepted")
	}
	if err := validate([]changelogFollowupPolicy{other}, target.CommitSHA, target.ParentSHA); err == nil {
		t.Fatal("unapproved identity was accepted")
	}
	if err := validate([]changelogFollowupPolicy{target, target}, target.CommitSHA, target.ParentSHA); err == nil {
		t.Fatal("duplicate policy identity was accepted")
	}
	malformed := other
	malformed.CommitSHA = "HEAD"
	if err := validate([]changelogFollowupPolicy{malformed, target}, target.CommitSHA, target.ParentSHA); err == nil {
		t.Fatal("malformed unrelated policy was accepted")
	}
	mutated := target
	mutated.CandidateSHA256 = strings.Repeat("0", 64)
	if err := validate([]changelogFollowupPolicy{other, mutated}, target.CommitSHA, target.ParentSHA); err == nil {
		t.Fatal("wrong candidate digest was accepted")
	}
}

func fixtureSnapshot(version string) snapshot {
	contents := make(snapshot, len(versionTargets))
	for _, item := range versionTargets {
		if item.Path == "README.md" {
			contents[item.Path] = []byte("Current source version: **" + version + "**.\n")
			continue
		}
		var value strings.Builder
		for i := 0; i < item.Count; i++ {
			value.WriteString("version = \"")
			value.WriteString(version)
			value.WriteString("\"\n")
		}
		contents[item.Path] = []byte(value.String())
	}
	return contents
}

func validChangelog(version string) []byte {
	return []byte("# Release " + version + "\n\n### FIXED 🐛\n- **CI/CD:** Validate the version contract.\n\n---\n\n# Release v1.00.0\n")
}

func prependRelease(version string, baseline []byte) []byte {
	prefix := []byte("# Release " + version + "\n\n### FIXED 🐛\n- **CI/CD:** Validate the version contract.\n\n---\n\n")
	return append(prefix, baseline...)
}

func fixtureBaseline(version string) snapshot {
	contents := fixtureSnapshot(version)
	contents[changelogPath] = validChangelog(version)
	return contents
}

func writeFixture(t *testing.T, repo, version string) snapshot {
	t.Helper()
	contents := fixtureSnapshot(version)
	for _, item := range versionTargets {
		path := filepath.Join(repo, filepath.FromSlash(item.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, contents[item.Path], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, changelogPath), validChangelog(version), 0o600); err != nil {
		t.Fatal(err)
	}
	return contents
}

func runTestGit(t *testing.T, repo string, arguments ...string) []byte {
	t.Helper()
	// #nosec G204 -- Git is the fixed executable, repo is a t.TempDir path, and every argument is a literal selected by the test.
	command := exec.Command("git", append([]string{"-C", repo}, arguments...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", arguments, err, output)
	}
	return output
}

func TestInspectSnapshotEnforcesCountsAndConsistency(t *testing.T) {
	t.Parallel()
	contents := fixtureSnapshot("v4.02.8")
	version, err := inspectSnapshot(contents)
	if err != nil || version.String() != "v4.02.8" {
		t.Fatalf("inspectSnapshot = (%s, %v)", version, err)
	}

	missing := fixtureSnapshot("v4.02.8")
	delete(missing, versionTargets[0].Path)
	if _, err := inspectSnapshot(missing); err == nil {
		t.Fatal("inspectSnapshot should reject a missing target")
	}

	wrongCount := fixtureSnapshot("v4.02.8")
	wrongCount[versionTargets[0].Path] = append(wrongCount[versionTargets[0].Path], []byte("other = \"v4.02.8\"\n")...)
	if _, err := inspectSnapshot(wrongCount); err == nil {
		t.Fatal("inspectSnapshot should reject an unexpected occurrence count")
	}

	inconsistent := fixtureSnapshot("v4.02.8")
	inconsistent[versionTargets[1].Path] = []byte("version = \"v4.02.9\"\n")
	if _, err := inspectSnapshot(inconsistent); err == nil {
		t.Fatal("inspectSnapshot should reject inconsistent versions")
	}
}

func TestBaselineInspectionAllowsOnlyTheREADMEBootstrap(t *testing.T) {
	t.Parallel()
	baseline := fixtureSnapshot("v4.02.8")
	baseline["README.md"] = []byte("# Historical README without a scoped current-version statement\n")
	version, err := inspectBaselineSnapshot(baseline)
	if err != nil || version.String() != "v4.02.8" {
		t.Fatalf("inspectBaselineSnapshot bootstrap = (%s, %v)", version, err)
	}
	if _, err := inspectSnapshot(baseline); err == nil {
		t.Fatal("candidate inspection accepted a missing scoped README version")
	}

	missingSource := fixtureSnapshot("v4.02.8")
	missingSource[versionTargets[0].Path] = []byte("no version here\n")
	if _, err := inspectBaselineSnapshot(missingSource); err == nil {
		t.Fatal("baseline inspection accepted a missing non-bootstrap source version")
	}
}

func TestReplaceVersionTokensIsExact(t *testing.T) {
	t.Parallel()
	contents := fixtureSnapshot("v4.02.8")
	contents["README.md"] = append(
		contents["README.md"],
		[]byte("Historical release v3.00.0 remains archived.\n")...,
	)
	oldVersion, _ := parseVersion("v4.02.8")
	newVersion, _ := parseVersion("v4.02.9")
	updated, err := replaceVersionTokens(contents, oldVersion, newVersion)
	if err != nil {
		t.Fatal(err)
	}
	version, err := inspectSnapshot(updated)
	if err != nil || version != newVersion {
		t.Fatalf("updated snapshot = (%s, %v), want %s", version, err, newVersion)
	}
	for _, item := range versionTargets {
		if bytes.Contains(updated[item.Path], []byte(oldVersion.String())) {
			t.Fatalf("%s still contains %s", item.Path, oldVersion)
		}
	}
	if !bytes.Contains(updated["README.md"], []byte("Historical release v3.00.0 remains archived.")) {
		t.Fatal("README historical version reference was not preserved")
	}

	unexpected := fixtureSnapshot("v4.02.80")
	if _, err := replaceVersionTokens(unexpected, oldVersion, newVersion); err == nil {
		t.Fatal("replacement must not rewrite a version that merely shares a prefix")
	}
}

func TestInstallerCanReportTheCanonicalRuntimeVersion(t *testing.T) {
	t.Parallel()
	const installer = `package cmd
import "fmt"
import "syswarden-cli/pkg/system"
var installCmd = func() {
	fmt.Printf("SYSwarden %s installation operations completed.\n", system.Version)
}
`
	old, _ := parseVersion("v4.02.8")
	next, _ := parseVersion("v4.02.9")
	contents := fixtureSnapshot(old.String())
	contents[installerVersionTarget] = []byte(installer)
	if got, err := inspectSnapshot(contents); err != nil || got != old {
		t.Fatalf("delegated version = %v, %v", got, err)
	}
	updated, err := replaceVersionTokens(contents, old, next)
	if err != nil || string(updated[installerVersionTarget]) != installer {
		t.Fatalf("changing the canonical version changed its consumer: %v", err)
	}
	if got, err := inspectSnapshot(updated); err != nil || got != next {
		t.Fatalf("updated delegated version = %v, %v", got, err)
	}
	for _, change := range [][2]string{
		{"syswarden-cli/pkg/system", "another/system"},
		{"installCmd", "unrelatedCommand"},
		{"system.Version", "system.Other"},
		{"fmt.Printf", "// fmt.Printf"},
	} {
		contents[installerVersionTarget] = []byte(strings.ReplaceAll(installer, change[0], change[1]))
		if _, err := inspectSnapshot(contents); err == nil {
			t.Fatalf("accepted an installer without its versioned output after replacing %q", change[0])
		}
		if _, err := replaceVersionTokens(contents, old, next); err == nil {
			t.Fatalf("prepared an installer without its versioned output after replacing %q", change[0])
		}
	}
}

func TestValidateChangelogContract(t *testing.T) {
	t.Parallel()
	version, _ := parseVersion("v4.02.9")
	tests := []struct {
		name      string
		data      []byte
		wantError bool
	}{
		{name: "valid", data: validChangelog("v4.02.9")},
		{name: "valid CRLF and BOM", data: append([]byte("\xef\xbb\xbf"), bytes.ReplaceAll(validChangelog("v4.02.9"), []byte("\n"), []byte("\r\n"))...)},
		{name: "wrong version", data: validChangelog("v4.02.8"), wantError: true},
		{name: "leading blank", data: append([]byte("\n"), validChangelog("v4.02.9")...), wantError: true},
		{name: "missing separator", data: []byte("# Release v4.02.9\n### FIXED\n- Fix\n"), wantError: true},
		{name: "indented separator", data: []byte("# Release v4.02.9\n### FIXED\n- Fix\n ---\n"), wantError: true},
		{name: "missing section", data: []byte("# Release v4.02.9\n- Fix\n---\n"), wantError: true},
		{name: "empty section", data: []byte("# Release v4.02.9\n### \n- Fix\n---\n"), wantError: true},
		{name: "missing bullet", data: []byte("# Release v4.02.9\n### FIXED\nText\n---\n"), wantError: true},
		{name: "empty bullet", data: []byte("# Release v4.02.9\n### FIXED\n- \n---\n"), wantError: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := validateChangelog(test.data, version)
			if (err != nil) != test.wantError {
				t.Fatalf("validateChangelog error = %v, wantError %v", err, test.wantError)
			}
		})
	}
}

func TestChangelogHistoryPreservesBaselineBytes(t *testing.T) {
	t.Parallel()
	baseline := validChangelog("v4.02.8")
	candidate := prependRelease("v4.02.9", baseline)
	history, err := changelogHistory(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(history, baseline) {
		t.Fatal("changelogHistory did not return the exact baseline bytes")
	}

	for _, candidate := range [][]byte{
		[]byte("# Release v4.02.9\n### FIXED\n- Fix\n"),
		[]byte("# Release v4.02.9\n### FIXED\n- Fix\n---\n"),
		[]byte("# Release v4.02.9\n### FIXED\n- Fix\n---\n\n"),
	} {
		if _, err := changelogHistory(candidate); err == nil {
			t.Fatalf("changelogHistory unexpectedly accepted missing history: %q", candidate)
		}
	}
}

func TestWriteSnapshotAtomicallyPreservesModes(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	original := writeFixture(t, repo, "v4.02.8")
	oldVersion, _ := parseVersion("v4.02.8")
	newVersion, _ := parseVersion("v4.02.9")
	updated, err := replaceVersionTokens(original, oldVersion, newVersion)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSnapshotAtomically(repo, original, updated); err != nil {
		t.Fatal(err)
	}
	actual, err := readWorktree(repo)
	if err != nil {
		t.Fatal(err)
	}
	version, err := inspectSnapshot(actual)
	if err != nil || version != newVersion {
		t.Fatalf("written snapshot = (%s, %v), want %s", version, err, newVersion)
	}
	for _, item := range versionTargets {
		info, err := os.Stat(filepath.Join(repo, filepath.FromSlash(item.Path)))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode for %s = %o, want 600", item.Path, info.Mode().Perm())
		}
	}
}

func TestWriteSnapshotRollbackOnCommitFailure(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	original := writeFixture(t, repo, "v4.02.8")
	oldVersion, _ := parseVersion("v4.02.8")
	newVersion, _ := parseVersion("v4.02.9")
	updated, err := replaceVersionTokens(original, oldVersion, newVersion)
	if err != nil {
		t.Fatal(err)
	}
	renames := 0
	injected := errors.New("injected rename failure")
	err = writeSnapshotWithRename(repo, original, updated, func(root *os.Root, oldPath, newPath string) error {
		renames++
		if renames == 3 {
			return injected
		}
		return root.Rename(oldPath, newPath)
	})
	if !errors.Is(err, injected) {
		t.Fatalf("writeSnapshotWithRename error = %v, want injected failure", err)
	}
	actual, readErr := readWorktree(repo)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !snapshotsEqual(original, actual) {
		t.Fatal("transaction failure did not restore every original target")
	}
	for _, item := range versionTargets {
		matches, globErr := filepath.Glob(filepath.Join(filepath.Dir(filepath.Join(repo, filepath.FromSlash(item.Path))), ".versionctl-*"))
		if globErr != nil {
			t.Fatal(globErr)
		}
		if len(matches) != 0 {
			t.Fatalf("transaction failure left temporary files for %s: %v", item.Path, matches)
		}
	}
}

func TestRollbackFilesReportsUnrecoverableTarget(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	root, openErr := openRepositoryRoot(repo)
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer root.Close()
	err := rollbackFiles(root, []stagedFile{{targetPath: "missing/target.go", original: []byte("original"), mode: 0o600}})
	if err == nil {
		t.Fatal("rollbackFiles should report an unrecoverable target")
	}
}

func TestRealGitReadOnlyOperations(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	writeFixture(t, repo, "v4.02.8")
	commands := [][]string{
		{"init", "-q"},
		{"config", "user.name", "Version Test"},
		{"config", "user.email", "version-test@example.invalid"},
		{"add", "."},
		{"commit", "-qm", "Initial fixture"},
		{"tag", "-am", "Version v4.02.8", "v4.02.8"},
	}
	for _, args := range commands {
		runTestGit(t, repo, args...)
	}
	git := realGit{}
	data, err := git.fileAtRef(repo, "HEAD", versionTargets[0].Path)
	if err != nil || !bytes.Contains(data, []byte("v4.02.8")) {
		t.Fatalf("fileAtRef = (%q, %v)", data, err)
	}
	if exists, err := git.tagExists(repo, "v4.02.8"); err != nil || !exists {
		t.Fatalf("tagExists(existing) = (%v, %v)", exists, err)
	}
	if exists, err := git.tagExists(repo, "v4.02.9"); err != nil || exists {
		t.Fatalf("tagExists(missing) = (%v, %v)", exists, err)
	}
	if matches, err := git.tagMatchesHead(repo, "v4.02.8"); err != nil || !matches {
		t.Fatalf("tagMatchesHead(at tagged commit) = (%v, %v)", matches, err)
	}
	if err := os.WriteFile(filepath.Join(repo, "post-tag.txt"), []byte("new commit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "post-tag.txt"}, {"commit", "-qm", "Post-tag commit"}} {
		runTestGit(t, repo, args...)
	}
	if matches, err := git.tagMatchesHead(repo, "v4.02.8"); err != nil || matches {
		t.Fatalf("tagMatchesHead(after HEAD advanced) = (%v, %v)", matches, err)
	}
	lockPath, err := git.lockPath(repo)
	if err != nil || filepath.Base(lockPath) != "versionctl.lock" {
		t.Fatalf("lockPath = (%q, %v)", lockPath, err)
	}
	status := runTestGit(t, repo, "status", "--porcelain=v1")
	if len(status) != 0 {
		t.Fatalf("read-only Git operations changed repository: %q", status)
	}
}

func TestValidateGitRef(t *testing.T) {
	t.Parallel()
	for _, ref := range []string{"HEAD", "HEAD^", "main", "origin/main", "371d353e871fedb410b08f0618a1ae6aa2f7fedc"} {
		if err := validateGitRef(ref); err != nil {
			t.Errorf("validateGitRef(%q): %v", ref, err)
		}
	}
	for _, ref := range []string{"", "-n", "HEAD:evil", "main..other", "HEAD@{1}", "refs//heads/main", "main path", "$(touch bad)"} {
		if err := validateGitRef(ref); err == nil {
			t.Errorf("validateGitRef(%q) unexpectedly succeeded", ref)
		}
	}
}

func TestRealGitPrepareStateAllowsDirtyWorktreeButRejectsUnsafeGitState(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeFixture(t, repo, "v4.02.8")
	commands := [][]string{
		{"init", "-q", "-b", "main"},
		{"config", "user.name", "Version Test"},
		{"config", "user.email", "version-test@example.invalid"},
		{"add", "."},
		{"commit", "-qm", "Initial fixture"},
	}
	for _, args := range commands {
		runTestGit(t, repo, args...)
	}
	git := realGit{}
	state, err := git.capturePrepareState(repo, "")
	if err != nil {
		t.Fatalf("capture safe state: %v", err)
	}
	if state.Branch != "main" || !fullGitSHA.MatchString(state.Head) {
		t.Fatalf("unexpected prepare state: %#v", state)
	}
	if err := os.WriteFile(filepath.Join(repo, "untracked-candidate.txt"), []byte("candidate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := git.capturePrepareState(repo, state.Head); err != nil {
		t.Fatalf("dirty unstaged worktree must remain allowed: %v", err)
	}
	runTestGit(t, repo, "add", "untracked-candidate.txt")
	if _, err := git.capturePrepareState(repo, ""); err == nil || !strings.Contains(err.Error(), "empty Git index") {
		t.Fatalf("staged index error = %v", err)
	}
}

func TestRealGitPrepareStateRejectsDetachedHeadAndNonDescendantBranch(t *testing.T) {
	t.Parallel()
	newRepo := func(t *testing.T) string {
		t.Helper()
		repo := t.TempDir()
		writeFixture(t, repo, "v4.02.8")
		for _, args := range [][]string{
			{"init", "-q", "-b", "main"},
			{"config", "user.name", "Version Test"},
			{"config", "user.email", "version-test@example.invalid"},
			{"add", "."},
			{"commit", "-qm", "Initial fixture"},
		} {
			runTestGit(t, repo, args...)
		}
		return repo
	}
	git := realGit{}
	detached := newRepo(t)
	runTestGit(t, detached, "checkout", "--detach", "-q")
	if _, err := git.capturePrepareState(detached, ""); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Fatalf("detached HEAD error = %v", err)
	}

	unrelated := newRepo(t)
	runTestGit(t, unrelated, "checkout", "--orphan", "unrelated", "-q")
	if err := os.WriteFile(filepath.Join(unrelated, "orphan.txt"), []byte("orphan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "."}, {"commit", "-qm", "Unrelated fixture"}} {
		runTestGit(t, unrelated, args...)
	}
	if _, err := git.capturePrepareState(unrelated, ""); err == nil || !strings.Contains(err.Error(), "ancestor") {
		t.Fatalf("unrelated branch error = %v", err)
	}
}

func TestWorktreeOutsideTargetsDigestTracksAllOtherCandidateFiles(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeFixture(t, repo, "v4.02.8")
	before, err := filesystemOutsideTargetsDigest(repo)
	if err != nil {
		t.Fatal(err)
	}
	firstTarget := filepath.Join(repo, filepath.FromSlash(versionTargets[0].Path))
	if err := os.WriteFile(firstTarget, []byte("version = \"v4.02.9\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterTarget, err := filesystemOutsideTargetsDigest(repo)
	if err != nil || afterTarget != before {
		t.Fatalf("target-only digest = (%s, %v), want %s", afterTarget, err, before)
	}
	if err := os.WriteFile(filepath.Join(repo, "unrelated.txt"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterOther, err := filesystemOutsideTargetsDigest(repo)
	if err != nil {
		t.Fatal(err)
	}
	if afterOther == before {
		t.Fatal("non-target worktree change was not detected")
	}
}

func TestRealGitWorktreeDigestIncludesCandidateAndIgnoresBuildArtifacts(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeFixture(t, repo, "v4.02.8")
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("dist/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"config", "user.name", "Version Test"},
		{"config", "user.email", "version-test@example.invalid"},
		{"add", "."},
		{"commit", "-qm", "Initial fixture"},
	} {
		runTestGit(t, repo, args...)
	}
	git := realGit{}
	before, err := git.worktreeOutsideTargetsDigest(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "dist"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "dist", "ignored.bin"), []byte("build\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterIgnored, err := git.worktreeOutsideTargetsDigest(repo)
	if err != nil || afterIgnored != before {
		t.Fatalf("ignored artifact digest = (%s, %v), want %s", afterIgnored, err, before)
	}
	if err := os.WriteFile(filepath.Join(repo, "candidate.txt"), []byte("candidate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterCandidate, err := git.worktreeOutsideTargetsDigest(repo)
	if err != nil {
		t.Fatal(err)
	}
	if afterCandidate == before {
		t.Fatal("untracked candidate file was not included in the worktree digest")
	}
}

func TestRealGitWorktreeDigestRepresentsTrackedDeletion(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeFixture(t, repo, "v4.02.8")
	deletedPath := filepath.Join(repo, "tracked-candidate.txt")
	if err := os.WriteFile(deletedPath, []byte("tracked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"config", "user.name", "Version Test"},
		{"config", "user.email", "version-test@example.invalid"},
		{"add", "."},
		{"commit", "-qm", "Initial fixture"},
	} {
		runTestGit(t, repo, args...)
	}
	git := realGit{}
	before, err := git.worktreeOutsideTargetsDigest(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(deletedPath); err != nil {
		t.Fatal(err)
	}
	deleted, err := git.worktreeOutsideTargetsDigest(repo)
	if err != nil {
		t.Fatalf("digest tracked deletion: %v", err)
	}
	if deleted == before {
		t.Fatal("tracked deletion was not represented in the worktree digest")
	}
	repeated, err := git.worktreeOutsideTargetsDigest(repo)
	if err != nil || repeated != deleted {
		t.Fatalf("stable tracked deletion digest = (%s, %v), want %s", repeated, err, deleted)
	}
}
