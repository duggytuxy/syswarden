package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type target struct {
	Path          string
	Count         int
	ScopedPattern *regexp.Regexp
	HeadOptional  bool
}

const installerVersionTarget = "src/core/syswarden-cli/cmd/install.go"

var versionTargets = []target{
	{Path: "src/core/syswarden-cli/pkg/system/upgrade.go", Count: 1},
	{Path: "src/core/syswarden-tui/main.go", Count: 1},
	{Path: installerVersionTarget, Count: 1},
	{Path: "src/core/syswarden-cli/config/default.go", Count: 1},
	{Path: "src/core/syswarden-cli/pkg/integration/webhook.go", Count: 1},
	{Path: "src/core/syswarden-core/webhook/discord.go", Count: 3},
	{
		Path:          "README.md",
		Count:         1,
		ScopedPattern: regexp.MustCompile(`(?m)^Current source version: \*\*(v[0-9]+\.[0-9]{2}\.[0-9]+)\*\*\.$`),
		HeadOptional:  true,
	},
}

const changelogPath = "changelog.md"

const (
	approvedChangelogResetFrom   = "v4.02.14"
	approvedChangelogResetTo     = "v4.03.0"
	approvedChangelogArchiveHash = "a6ebcab7a81769c52147be710622995779cedf9523270cf08cf03e275501cde5"
	approvedChangelogArchiveLine = "Archived pre-v4.03.0 changelog SHA-256: " + approvedChangelogArchiveHash + "\n"

	approvedChangelogRewriteFrom        = "v4.03.2"
	approvedChangelogRewriteTo          = "v4.03.3"
	approvedChangelogRewriteBaseHash    = "f978c898c30b0d40a476c09c91fc4b6d13648bc4e9298fb117593cf6e9a4d53f"
	approvedChangelogRewriteHistoryHash = "77189b49b1c78c745f6b8d351c9837e4d7bed1bc281daec0a87249a8e6d341fa"

	approvedChangelogFollowupCommit        = "41471a95dd7dc50173aed849126ba4a7e62563aa"
	approvedChangelogFollowupParent        = "44e43fa4186ebbf4dfd1b281b17c4d0c55f426dc"
	approvedChangelogFollowupVersion       = "v4.10.0"
	approvedChangelogFollowupSubject       = "Security : attest native signing environment protection (#157)"
	approvedChangelogFollowupBaseHash      = "04102be314ebbbbd06073caf86dc3cda7d690defbf0b8f014ad7714dc6c4b73c"
	approvedChangelogFollowupCandidateHash = "7aafe544ad7f6a9ec678fc722992f83f0088632ff7dd0c33bbf54ca4537f8902"

	approvedChangelogFollowupPR161Commit        = "06aaf5cffd5892b228be71fc27a6ed50888c2687"
	approvedChangelogFollowupPR161Parent        = "360e8189c812e26f47b1beffd3d5dc86d188a449"
	approvedChangelogFollowupPR161Version       = "v4.10.0"
	approvedChangelogFollowupPR161Subject       = "Fix : sign the exact APK control stream (#161)"
	approvedChangelogFollowupPR161BaseHash      = "7aafe544ad7f6a9ec678fc722992f83f0088632ff7dd0c33bbf54ca4537f8902"
	approvedChangelogFollowupPR161CandidateHash = "637597c8343dfcefb1562088ebd483a0c334529118be6e393a2cadea340ac281"

	approvedChangelogFollowupPR167Commit        = "95ab8d1ad185f6a6f7ad507bf194fbde9a6e28f0"
	approvedChangelogFollowupPR167Parent        = "dd78da07ab0a20fd2e560403231740ba9ed396d7"
	approvedChangelogFollowupPR167Version       = "v4.10.0"
	approvedChangelogFollowupPR167Subject       = "Docs : record v4.10.0 lifecycle and telemetry corrections (#167)"
	approvedChangelogFollowupPR167BaseHash      = "637597c8343dfcefb1562088ebd483a0c334529118be6e393a2cadea340ac281"
	approvedChangelogFollowupPR167CandidateHash = "defc336ef48123c6ae936bda26b43a300c9a7b1ee2954f014468f44dd5d7f8d3"
)

type changelogResetPolicy struct {
	From          string
	To            string
	BaseSHA256    string
	ArchiveSuffix string
}

var approvedChangelogReset = changelogResetPolicy{
	From:          approvedChangelogResetFrom,
	To:            approvedChangelogResetTo,
	BaseSHA256:    approvedChangelogArchiveHash,
	ArchiveSuffix: approvedChangelogArchiveLine,
}

type changelogRewritePolicy struct {
	From          string
	To            string
	BaseSHA256    string
	HistorySHA256 string
}

// approvedChangelogRewrite is a single-use exception for the exact v4.03.2
// post-publication history seal merged with v4.03.3. Binding both byte streams
// prevents this exception from authorizing any other historical rewrite.
var approvedChangelogRewrite = changelogRewritePolicy{
	From:          approvedChangelogRewriteFrom,
	To:            approvedChangelogRewriteTo,
	BaseSHA256:    approvedChangelogRewriteBaseHash,
	HistorySHA256: approvedChangelogRewriteHistoryHash,
}

type changelogFollowupPolicy struct {
	CommitSHA       string
	ParentSHA       string
	Version         string
	Subject         string
	BaseSHA256      string
	CandidateSHA256 string
}

// approvedChangelogFollowup is a single-use exception for the exact PR157
// v4.10.0 changelog update. The commit, its parent, the unchanged version,
// exact subject, and both byte streams are sealed so this cannot authorize a
// different commit or become a reusable same-version changelog path.
var approvedChangelogFollowup = changelogFollowupPolicy{
	CommitSHA:       approvedChangelogFollowupCommit,
	ParentSHA:       approvedChangelogFollowupParent,
	Version:         approvedChangelogFollowupVersion,
	Subject:         approvedChangelogFollowupSubject,
	BaseSHA256:      approvedChangelogFollowupBaseHash,
	CandidateSHA256: approvedChangelogFollowupCandidateHash,
}

// approvedChangelogFollowupPR161 is a single-use exception for the exact
// PR161 APK control-stream correction. It extends no general permission to
// edit an active release changelog after its version transition.
var approvedChangelogFollowupPR161 = changelogFollowupPolicy{
	CommitSHA:       approvedChangelogFollowupPR161Commit,
	ParentSHA:       approvedChangelogFollowupPR161Parent,
	Version:         approvedChangelogFollowupPR161Version,
	Subject:         approvedChangelogFollowupPR161Subject,
	BaseSHA256:      approvedChangelogFollowupPR161BaseHash,
	CandidateSHA256: approvedChangelogFollowupPR161CandidateHash,
}

// approvedChangelogFollowupPR167 is a single-use exception for the exact
// PR167 lifecycle and telemetry changelog correction. It extends no general
// permission to edit an active release changelog after its version transition.
var approvedChangelogFollowupPR167 = changelogFollowupPolicy{
	CommitSHA:       approvedChangelogFollowupPR167Commit,
	ParentSHA:       approvedChangelogFollowupPR167Parent,
	Version:         approvedChangelogFollowupPR167Version,
	Subject:         approvedChangelogFollowupPR167Subject,
	BaseSHA256:      approvedChangelogFollowupPR167BaseHash,
	CandidateSHA256: approvedChangelogFollowupPR167CandidateHash,
}

var approvedChangelogFollowups = []changelogFollowupPolicy{
	approvedChangelogFollowup,
	approvedChangelogFollowupPR161,
	approvedChangelogFollowupPR167,
}

type snapshot map[string][]byte

func snapshotEqual(left, right snapshot) bool {
	if len(left) != len(right) {
		return false
	}
	for path, data := range left {
		if !bytes.Equal(data, right[path]) {
			return false
		}
	}
	return true
}

func readWorktree(repo string) (snapshot, error) {
	root, err := openRepositoryRoot(repo)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	contents := make(snapshot, len(versionTargets))
	for _, item := range versionTargets {
		data, err := root.ReadFile(filepath.FromSlash(item.Path))
		if err != nil {
			return nil, fmt.Errorf("read version target %s: %w", item.Path, err)
		}
		contents[item.Path] = data
	}
	return contents, nil
}

func readSnapshotAtRef(git gitClient, repo, ref string) (snapshot, error) {
	contents := make(snapshot, len(versionTargets))
	for _, item := range versionTargets {
		data, err := git.fileAtRef(repo, ref, item.Path)
		if err != nil {
			return nil, err
		}
		contents[item.Path] = data
	}
	return contents, nil
}

func openRepositoryRoot(repo string) (*os.Root, error) {
	root, err := os.OpenRoot(repo)
	if err != nil {
		return nil, fmt.Errorf("open repository root: %w", err)
	}
	return root, nil
}

func readRepoFile(repo, path string) ([]byte, error) {
	root, err := openRepositoryRoot(repo)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.FromSlash(path))
}

func openVersionLockRoot(lockPath string) (*os.Root, string, error) {
	const lockName = "versionctl.lock"
	if filepath.Base(lockPath) != lockName {
		return nil, "", fmt.Errorf("Git returned an unexpected versionctl lock name: %s", lockPath)
	}
	// #nosec G703 -- The parent is resolved by `git rev-parse --git-path` with the fixed lock name and the basename is checked above.
	root, err := os.OpenRoot(filepath.Dir(lockPath))
	if err != nil {
		return nil, "", fmt.Errorf("open versionctl lock directory: %w", err)
	}
	return root, lockName, nil
}

func inspectSnapshot(contents snapshot) (Version, error) {
	return inspectSnapshotWithOptionalHeadTargets(contents, false)
}

func inspectBaselineSnapshot(contents snapshot) (Version, error) {
	return inspectSnapshotWithOptionalHeadTargets(contents, true)
}

func inspectSnapshotWithOptionalHeadTargets(contents snapshot, allowOptional bool) (Version, error) {
	var common Version
	commonSet := false
	for _, item := range versionTargets {
		data, ok := contents[item.Path]
		if !ok {
			return Version{}, fmt.Errorf("missing version target %s", item.Path)
		}
		matches := targetVersionMatches(item, data)
		if len(matches) == 0 && item.Path == installerVersionTarget && installerReportsSystemVersion(data) {
			continue
		}
		if allowOptional && item.HeadOptional && len(matches) == 0 {
			continue
		}
		if len(matches) != item.Count {
			return Version{}, fmt.Errorf("version target %s contains %d version occurrence(s); expected exactly %d", item.Path, len(matches), item.Count)
		}
		for _, match := range matches {
			version, err := parseVersion(string(match))
			if err != nil {
				return Version{}, fmt.Errorf("version target %s: %w", item.Path, err)
			}
			if !commonSet {
				common = version
				commonSet = true
			} else if version != common {
				return Version{}, fmt.Errorf("version target %s contains %s; expected %s", item.Path, version, common)
			}
		}
	}
	if !commonSet {
		return Version{}, errors.New("no version occurrence found")
	}
	return common, nil
}

func replaceVersionTokens(contents snapshot, oldVersion, newVersion Version) (snapshot, error) {
	updated := make(snapshot, len(contents))
	oldText := oldVersion.String()
	newText := newVersion.String()
	for _, item := range versionTargets {
		data := contents[item.Path]
		if item.Path == installerVersionTarget && !versionToken.Match(data) && installerReportsSystemVersion(data) {
			updated[item.Path] = bytes.Clone(data)
			continue
		}
		replacements := 0
		var replaced []byte
		if item.ScopedPattern == nil {
			replaced = versionToken.ReplaceAllFunc(data, func(match []byte) []byte {
				if string(match) != oldText {
					return match
				}
				replacements++
				return []byte(newText)
			})
		} else {
			replaced = item.ScopedPattern.ReplaceAllFunc(data, func(match []byte) []byte {
				parts := item.ScopedPattern.FindSubmatch(match)
				if len(parts) != 2 || string(parts[1]) != oldText {
					return match
				}
				replacements++
				return bytes.Replace(match, parts[1], []byte(newText), 1)
			})
		}
		if replacements != item.Count {
			return nil, fmt.Errorf("version target %s would replace %d occurrence(s); expected exactly %d", item.Path, replacements, item.Count)
		}
		updated[item.Path] = replaced
	}
	return updated, nil
}

func targetVersionMatches(item target, data []byte) [][]byte {
	if item.ScopedPattern == nil {
		return versionToken.FindAll(data, -1)
	}
	records := item.ScopedPattern.FindAllSubmatch(data, -1)
	matches := make([][]byte, 0, len(records))
	for _, record := range records {
		if len(record) == 2 {
			matches = append(matches, record[1])
		}
	}
	return matches
}

// The current installer prints the same variable as the updater. Historical
// installers retain their independently versioned literal and its count check.
func installerReportsSystemVersion(data []byte) bool {
	file, err := parser.ParseFile(token.NewFileSet(), installerVersionTarget, data, 0)
	if err != nil || file.Name.Name != "cmd" {
		return false
	}
	imports := map[string]bool{}
	for _, spec := range file.Imports {
		if spec.Name == nil {
			imports[spec.Path.Value] = true
		}
	}
	if !imports[`"fmt"`] || !imports[`"syswarden-cli/pkg/system"`] {
		return false
	}
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.VAR {
			continue
		}
		for _, spec := range group.Specs {
			value := spec.(*ast.ValueSpec)
			if len(value.Names) != 1 || value.Names[0].Name != "installCmd" {
				continue
			}
			reports := false
			ast.Inspect(value, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 || !versionSelector(call.Fun, "fmt", "Printf") {
					return true
				}
				message, ok := call.Args[0].(*ast.BasicLit)
				if ok && message.Kind == token.STRING && strings.Contains(message.Value, "%s installation operations completed") &&
					versionSelector(call.Args[1], "system", "Version") {
					reports = true
				}
				return true
			})
			return reports
		}
	}
	return false
}

func versionSelector(expr ast.Expr, qualifier, field string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == qualifier && sel.Sel.Name == field
}

func validateChangelog(data []byte, expected Version) error {
	normalized := strings.ReplaceAll(string(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 || lines[0] != "# Release "+expected.String() {
		actual := ""
		if len(lines) > 0 {
			actual = lines[0]
		}
		return fmt.Errorf("changelog first heading is %q; expected %q", actual, "# Release "+expected.String())
	}

	separator := -1
	for i := 1; i < len(lines); i++ {
		if lines[i] == "---" {
			separator = i
			break
		}
	}
	if separator < 0 {
		return errors.New("changelog first release block has no exact --- separator")
	}

	hasSection := false
	hasBullet := false
	for _, line := range lines[1:separator] {
		if strings.HasPrefix(line, "### ") && strings.TrimSpace(strings.TrimPrefix(line, "### ")) != "" {
			hasSection = true
		}
		if strings.HasPrefix(line, "- ") && strings.TrimSpace(strings.TrimPrefix(line, "- ")) != "" {
			hasBullet = true
		}
	}
	if !hasSection || !hasBullet {
		return errors.New("changelog first release block must contain at least one ### section and one non-empty - bullet")
	}
	return nil
}

func changelogHistory(data []byte) ([]byte, error) {
	lineStart := 0
	for lineStart <= len(data) {
		lineEnd := bytes.IndexByte(data[lineStart:], '\n')
		nextLine := len(data)
		if lineEnd >= 0 {
			lineEnd += lineStart
			nextLine = lineEnd + 1
		} else {
			lineEnd = len(data)
		}
		line := data[lineStart:lineEnd]
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if bytes.Equal(line, []byte("---")) {
			historyStart := nextLine
			if historyStart < len(data) && data[historyStart] == '\n' {
				historyStart++
			} else if historyStart+1 < len(data) && data[historyStart] == '\r' && data[historyStart+1] == '\n' {
				historyStart += 2
			}
			if historyStart >= len(data) {
				return nil, errors.New("changelog release separator has no historical suffix")
			}
			return data[historyStart:], nil
		}
		if nextLine >= len(data) {
			break
		}
		lineStart = nextLine
	}
	return nil, errors.New("changelog first release block has no exact --- separator")
}

func validateChangelogHistoryTransition(base, candidate []byte, previous, next Version) error {
	return validateChangelogHistoryTransitionWithPolicies(base, candidate, previous, next, approvedChangelogReset, approvedChangelogRewrite)
}

func validateChangelogHistoryTransitionWithPolicy(base, candidate []byte, previous, next Version, policy changelogResetPolicy) error {
	return validateChangelogHistoryTransitionWithPolicies(base, candidate, previous, next, policy, changelogRewritePolicy{})
}

func validateChangelogHistoryTransitionWithPolicies(
	base, candidate []byte,
	previous, next Version,
	resetPolicy changelogResetPolicy,
	rewritePolicy changelogRewritePolicy,
) error {
	history, err := changelogHistory(candidate)
	if err != nil {
		return err
	}
	if bytes.Equal(history, base) {
		return nil
	}
	if previous.String() == rewritePolicy.From && next.String() == rewritePolicy.To {
		baseDigest := sha256.Sum256(base)
		if hex.EncodeToString(baseDigest[:]) != rewritePolicy.BaseSHA256 {
			return errors.New("approved changelog rewrite baseline digest does not match")
		}
		historyDigest := sha256.Sum256(history)
		if hex.EncodeToString(historyDigest[:]) != rewritePolicy.HistorySHA256 {
			return errors.New("approved changelog rewrite history digest does not match")
		}
		return nil
	}
	if previous.String() != resetPolicy.From || next.String() != resetPolicy.To {
		return errors.New("candidate changelog must preserve the complete baseline changelog byte-for-byte after the new release separator")
	}
	digest := sha256.Sum256(base)
	if hex.EncodeToString(digest[:]) != resetPolicy.BaseSHA256 {
		return errors.New("approved changelog reset baseline digest does not match")
	}
	if !bytes.Equal(history, []byte(resetPolicy.ArchiveSuffix)) {
		return errors.New("approved changelog reset must contain only the exact archived-history digest line after the release separator")
	}
	return nil
}

func validateChangelogFollowupException(
	policy changelogFollowupPolicy,
	commitSHA, parentSHA string,
	parentVersion, currentVersion Version,
	message string,
	base, candidate []byte,
) error {
	if !fullGitSHA.MatchString(policy.CommitSHA) || !fullGitSHA.MatchString(policy.ParentSHA) {
		return errors.New("approved changelog follow-up policy contains an invalid Git identity")
	}
	if commitSHA != policy.CommitSHA || parentSHA != policy.ParentSHA {
		return errors.New("commit and parent do not match the approved changelog follow-up")
	}
	if parentVersion.String() != policy.Version || currentVersion.String() != policy.Version {
		return errors.New("version does not match the approved changelog follow-up")
	}
	if commitMessageSubject(message) != policy.Subject {
		return errors.New("commit subject does not match the approved changelog follow-up")
	}
	if bytes.Equal(base, candidate) {
		return errors.New("approved changelog follow-up requires a changed changelog")
	}
	baseDigest := sha256.Sum256(base)
	if hex.EncodeToString(baseDigest[:]) != policy.BaseSHA256 {
		return errors.New("approved changelog follow-up baseline digest does not match")
	}
	candidateDigest := sha256.Sum256(candidate)
	if hex.EncodeToString(candidateDigest[:]) != policy.CandidateSHA256 {
		return errors.New("approved changelog follow-up candidate digest does not match")
	}
	return nil
}

func validateChangelogFollowupExceptions(
	policies []changelogFollowupPolicy,
	commitSHA, parentSHA string,
	parentVersion, currentVersion Version,
	message string,
	base, candidate []byte,
) error {
	if len(policies) == 0 {
		return errors.New("no approved changelog follow-up policies are configured")
	}

	matching := -1
	identities := make(map[string]struct{}, len(policies))
	for index, policy := range policies {
		if !fullGitSHA.MatchString(policy.CommitSHA) || !fullGitSHA.MatchString(policy.ParentSHA) {
			return errors.New("approved changelog follow-up policy contains an invalid Git identity")
		}
		identity := policy.CommitSHA + "\x00" + policy.ParentSHA
		if _, exists := identities[identity]; exists {
			return errors.New("approved changelog follow-up policies contain a duplicate Git identity")
		}
		identities[identity] = struct{}{}
		if commitSHA == policy.CommitSHA && parentSHA == policy.ParentSHA {
			matching = index
		}
	}
	if matching < 0 {
		return errors.New("commit and parent do not match an approved changelog follow-up")
	}

	return validateChangelogFollowupException(
		policies[matching],
		commitSHA,
		parentSHA,
		parentVersion,
		currentVersion,
		message,
		base,
		candidate,
	)
}

func commitMessageSubject(message string) string {
	if end := strings.IndexAny(message, "\r\n"); end >= 0 {
		return message[:end]
	}
	return message
}

func readAndValidateChangelog(repo string, expected Version) error {
	data, err := readRepoFile(repo, changelogPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", changelogPath, err)
	}
	return validateChangelog(data, expected)
}

type stagedFile struct {
	targetPath string
	tempPath   string
	original   []byte
	mode       fs.FileMode
}

func writeSnapshotAtomically(repo string, original, updated snapshot) (err error) {
	return writeSnapshotWithRename(repo, original, updated, func(root *os.Root, oldPath, newPath string) error {
		return root.Rename(oldPath, newPath)
	})
}

func writeSnapshotWithRename(
	repo string,
	original, updated snapshot,
	rename func(*os.Root, string, string) error,
) (err error) {
	root, err := openRepositoryRoot(repo)
	if err != nil {
		return err
	}
	defer root.Close()

	staged := make([]stagedFile, 0, len(versionTargets))
	defer func() {
		for _, file := range staged {
			if file.tempPath != "" {
				_ = root.Remove(file.tempPath)
			}
		}
	}()

	for _, item := range versionTargets {
		targetPath := filepath.FromSlash(item.Path)
		info, statErr := root.Lstat(targetPath)
		if statErr != nil {
			return fmt.Errorf("stat version target %s: %w", item.Path, statErr)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("version target %s is not a regular file", item.Path)
		}
		temp, tempPath, createErr := createRootTemp(root, filepath.Dir(targetPath), ".versionctl-")
		if createErr != nil {
			return fmt.Errorf("stage version target %s: %w", item.Path, createErr)
		}
		entry := stagedFile{targetPath: targetPath, tempPath: tempPath, original: original[item.Path], mode: info.Mode().Perm()}
		staged = append(staged, entry)
		if chmodErr := temp.Chmod(info.Mode()); chmodErr != nil {
			_ = temp.Close()
			return fmt.Errorf("preserve mode for %s: %w", item.Path, chmodErr)
		}
		if _, writeErr := temp.Write(updated[item.Path]); writeErr != nil {
			_ = temp.Close()
			return fmt.Errorf("stage version target %s: %w", item.Path, writeErr)
		}
		if syncErr := temp.Sync(); syncErr != nil {
			_ = temp.Close()
			return fmt.Errorf("sync staged version target %s: %w", item.Path, syncErr)
		}
		if closeErr := temp.Close(); closeErr != nil {
			return fmt.Errorf("close staged version target %s: %w", item.Path, closeErr)
		}
	}

	committed := 0
	for i := range staged {
		if renameErr := rename(root, staged[i].tempPath, staged[i].targetPath); renameErr != nil {
			rollbackErr := rollbackFiles(root, staged[:committed])
			if rollbackErr != nil {
				return fmt.Errorf("commit version target %s: %w; rollback also failed: %v", versionTargets[i].Path, renameErr, rollbackErr)
			}
			return fmt.Errorf("commit version target %s: %w", versionTargets[i].Path, renameErr)
		}
		staged[i].tempPath = ""
		committed++
	}
	return nil
}

func createRootTemp(root *os.Root, directory, prefix string) (*os.File, string, error) {
	for range 100 {
		random := make([]byte, 16)
		if _, err := rand.Read(random); err != nil {
			return nil, "", fmt.Errorf("generate temporary file name: %w", err)
		}
		path := filepath.Join(directory, prefix+hex.EncodeToString(random))
		file, err := root.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return file, path, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("cannot allocate a unique temporary file")
}

func rollbackFiles(root *os.Root, files []stagedFile) error {
	var failures []string
	for i := len(files) - 1; i >= 0; i-- {
		file := files[i]
		temp, tempPath, err := createRootTemp(root, filepath.Dir(file.targetPath), ".versionctl-rollback-")
		if err == nil {
			err = temp.Chmod(file.mode)
		}
		if err == nil {
			_, err = temp.Write(file.original)
		}
		if err == nil {
			err = temp.Sync()
		}
		closeErr := error(nil)
		if temp != nil {
			closeErr = temp.Close()
		}
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = root.Rename(tempPath, file.targetPath)
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", file.targetPath, err))
			if temp != nil {
				_ = root.Remove(tempPath)
			}
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

type gitClient interface {
	fileAtRef(repo, ref, path string) ([]byte, error)
	tagExists(repo, tag string) (bool, error)
	tagMatchesHead(repo, tag string) (bool, error)
	commitParents(repo, ref string) ([]string, error)
	commitMessage(repo, ref string) (string, error)
	resolveCommit(repo, ref string) (string, error)
	lockPath(repo string) (string, error)
	capturePrepareState(repo, expectedHead string) (gitPrepareState, error)
	verifyPrepareState(repo string, expected gitPrepareState) error
	worktreeOutsideTargetsDigest(repo string) (string, error)
}

type gitPrepareState struct {
	Head   string
	Branch string
	Refs   string
}

type realGit struct{}

var safeGitRef = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._/-]*\^?$`)
var fullGitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func validateGitRef(ref string) error {
	if !safeGitRef.MatchString(ref) || strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.Contains(ref, "//") {
		return fmt.Errorf("unsafe or invalid Git ref %q", ref)
	}
	return nil
}

func validateManagedPath(path string) error {
	if path == changelogPath {
		return nil
	}
	for _, item := range versionTargets {
		if path == item.Path {
			return nil
		}
	}
	return fmt.Errorf("path %q is outside the managed version contract", path)
}

func (realGit) fileAtRef(repo, ref, path string) ([]byte, error) {
	if err := validateGitRef(ref); err != nil {
		return nil, err
	}
	if err := validateManagedPath(path); err != nil {
		return nil, err
	}
	// #nosec G204 -- Git is the fixed executable and both the ref and managed repository path are validated above; exec.Command does not invoke a shell.
	command := exec.Command("git", "-C", repo, "show", ref+":"+path)
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("read %s at Git ref %s: %w", path, ref, err)
	}
	return output, nil
}

func (realGit) tagExists(repo, tag string) (bool, error) {
	if _, err := parseVersion(tag); err != nil {
		return false, err
	}
	// #nosec G204 G702 -- Git is the fixed executable and tag is a canonical SYSwarden version validated above; exec.Command does not invoke a shell.
	command := exec.Command("git", "-C", repo, "show-ref", "--verify", "--quiet", "refs/tags/"+tag)
	err := command.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("check Git tag %s: %w", tag, err)
}

func (realGit) tagMatchesHead(repo, tag string) (bool, error) {
	if _, err := parseVersion(tag); err != nil {
		return false, err
	}
	git := realGit{}
	head, err := git.resolveCommit(repo, "HEAD")
	if err != nil {
		return false, err
	}
	tagCommit, err := git.resolveCommit(repo, "refs/tags/"+tag)
	if err != nil {
		return false, err
	}
	return head == tagCommit, nil
}

func (realGit) resolveCommit(repo, ref string) (string, error) {
	if err := validateGitRef(ref); err != nil {
		return "", err
	}
	// #nosec G204 -- Git is fixed and ref is validated above; exec.Command does not invoke a shell.
	command := exec.Command("git", "-C", repo, "rev-parse", "--verify", ref+"^{commit}")
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("resolve Git ref %s: %w", ref, err)
	}
	commit := strings.TrimSpace(string(output))
	if !fullGitSHA.MatchString(commit) {
		return "", fmt.Errorf("Git ref %s did not resolve to one full lowercase commit SHA", ref)
	}
	return commit, nil
}

func (realGit) commitParents(repo, ref string) ([]string, error) {
	if err := validateGitRef(ref); err != nil {
		return nil, err
	}
	// #nosec G204 -- Git is fixed and ref is validated above; exec.Command does not invoke a shell.
	command := exec.Command("git", "-C", repo, "rev-list", "--parents", "-n", "1", ref)
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("read parents of Git ref %s: %w", ref, err)
	}
	fields := strings.Fields(string(output))
	if len(fields) == 0 || !fullGitSHA.MatchString(fields[0]) {
		return nil, fmt.Errorf("Git ref %s did not resolve to one commit", ref)
	}
	parents := make([]string, 0, len(fields)-1)
	for _, parent := range fields[1:] {
		if !fullGitSHA.MatchString(parent) {
			return nil, fmt.Errorf("Git ref %s returned an invalid parent SHA %q", ref, parent)
		}
		parents = append(parents, parent)
	}
	return parents, nil
}

func (realGit) commitMessage(repo, ref string) (string, error) {
	if err := validateGitRef(ref); err != nil {
		return "", err
	}
	// #nosec G204 -- Git is fixed and ref is validated above; exec.Command does not invoke a shell.
	command := exec.Command("git", "-C", repo, "show", "-s", "--no-show-signature", "--format=%B", ref)
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("read message of Git ref %s: %w", ref, err)
	}
	return string(output), nil
}

func (realGit) lockPath(repo string) (string, error) {
	// #nosec G204 -- Git is the fixed executable and all options, including the lock name, are constants; repo is passed as the value of -C without a shell.
	command := exec.Command("git", "-C", repo, "rev-parse", "--git-path", "versionctl.lock")
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("resolve versionctl lock path: %w", err)
	}
	path := strings.TrimSpace(string(output))
	if !filepath.IsAbs(path) {
		path = filepath.Join(repo, path)
	}
	return filepath.Clean(path), nil
}

func gitCommandOutput(repo string, arguments ...string) (string, error) {
	// #nosec G204 G702 -- Git is the fixed executable, this private helper has constant-only call sites, and exec.Command passes arguments without a shell.
	command := exec.Command("git", append([]string{"-C", repo}, arguments...)...)
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(arguments, " "), err)
	}
	return strings.TrimSpace(string(output)), nil
}

func gitCommandQuiet(repo string, arguments ...string) error {
	// #nosec G204 G702 -- Git is the fixed executable, this private helper has constant-only call sites, and exec.Command passes arguments without a shell.
	command := exec.Command("git", append([]string{"-C", repo}, arguments...)...)
	if err := command.Run(); err != nil {
		return fmt.Errorf("git %s: %w", strings.Join(arguments, " "), err)
	}
	return nil
}

func (realGit) capturePrepareState(repo, expectedHead string) (gitPrepareState, error) {
	inside, err := gitCommandOutput(repo, "rev-parse", "--is-inside-work-tree")
	if err != nil || inside != "true" {
		return gitPrepareState{}, errors.New("version preparation requires a valid Git worktree")
	}
	branch, err := gitCommandOutput(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil || branch == "" {
		return gitPrepareState{}, errors.New("version preparation refuses a detached Git HEAD")
	}
	head, err := gitCommandOutput(repo, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil || !fullGitSHA.MatchString(head) {
		return gitPrepareState{}, errors.New("cannot resolve the candidate Git HEAD")
	}
	if expectedHead != "" {
		if !fullGitSHA.MatchString(expectedHead) {
			return gitPrepareState{}, fmt.Errorf("expected HEAD must be a full lowercase Git SHA, got %q", expectedHead)
		}
		if head != expectedHead {
			return gitPrepareState{}, fmt.Errorf("Git HEAD is %s; expected %s", head, expectedHead)
		}
	}
	if err := gitCommandQuiet(repo, "show-ref", "--verify", "--quiet", "refs/heads/main"); err != nil {
		return gitPrepareState{}, errors.New("local refs/heads/main is required for version preparation")
	}
	if err := gitCommandQuiet(repo, "merge-base", "--is-ancestor", "refs/heads/main", "HEAD"); err != nil {
		return gitPrepareState{}, errors.New("local main must be an ancestor of the candidate HEAD")
	}
	if err := gitCommandQuiet(repo, "diff", "--cached", "--quiet", "--exit-code", "--"); err != nil {
		return gitPrepareState{}, errors.New("version preparation requires an empty Git index; unstage the candidate before applying the bump")
	}
	refs, err := gitCommandOutput(repo, "for-each-ref", "--format=%(refname)%00%(objectname)")
	if err != nil {
		return gitPrepareState{}, err
	}
	return gitPrepareState{Head: head, Branch: branch, Refs: refs}, nil
}

func (git realGit) verifyPrepareState(repo string, expected gitPrepareState) error {
	current, err := git.capturePrepareState(repo, expected.Head)
	if err != nil {
		return err
	}
	if current.Branch != expected.Branch {
		return fmt.Errorf("Git branch changed during version preparation: %s -> %s", expected.Branch, current.Branch)
	}
	if current.Refs != expected.Refs {
		return errors.New("Git refs changed during version preparation")
	}
	return nil
}

func filesystemOutsideTargetsDigest(repo string) (string, error) {
	root, err := openRepositoryRoot(repo)
	if err != nil {
		return "", err
	}
	defer root.Close()

	excluded := make(map[string]struct{}, len(versionTargets))
	for _, item := range versionTargets {
		excluded[filepath.ToSlash(item.Path)] = struct{}{}
	}
	type entry struct {
		path string
		mode fs.FileMode
		data []byte
	}
	entries := make([]entry, 0)
	err = fs.WalkDir(root.FS(), ".", func(path string, item fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative := filepath.ToSlash(path)
		if relative == ".git" && item.IsDir() {
			return filepath.SkipDir
		}
		if relative == "." || item.IsDir() {
			return nil
		}
		if _, skip := excluded[relative]; skip {
			return nil
		}
		info, err := item.Info()
		if err != nil {
			return err
		}
		var data []byte
		if info.Mode().IsRegular() {
			data, err = root.ReadFile(filepath.FromSlash(relative))
		} else if info.Mode()&os.ModeSymlink != 0 {
			var target string
			target, err = root.Readlink(filepath.FromSlash(relative))
			data = []byte(target)
		} else {
			return fmt.Errorf("unsupported worktree entry during version preparation: %s", relative)
		}
		if err != nil {
			return err
		}
		entries = append(entries, entry{path: relative, mode: info.Mode(), data: data})
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("snapshot candidate worktree: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
	digest := sha256.New()
	for _, item := range entries {
		_, _ = digest.Write([]byte(item.path))
		_, _ = digest.Write([]byte{0})
		_, _ = digest.Write([]byte(item.mode.String()))
		_, _ = digest.Write([]byte{0})
		contentDigest := sha256.Sum256(item.data)
		_, _ = digest.Write(contentDigest[:])
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func (realGit) worktreeOutsideTargetsDigest(repo string) (string, error) {
	root, err := openRepositoryRoot(repo)
	if err != nil {
		return "", err
	}
	defer root.Close()

	// #nosec G204 -- The executable and every Git option are fixed constants; repo is a validated absolute directory argument, not shell input.
	command := exec.Command(
		"git", "-C", repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard",
	)
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("inventory candidate worktree: %w", err)
	}
	excluded := make(map[string]struct{}, len(versionTargets))
	for _, item := range versionTargets {
		excluded[item.Path] = struct{}{}
	}
	paths := bytes.Split(output, []byte{0})
	type entry struct {
		path    string
		mode    fs.FileMode
		data    []byte
		missing bool
	}
	entries := make([]entry, 0, len(paths))
	for _, raw := range paths {
		if len(raw) == 0 {
			continue
		}
		relative := filepath.ToSlash(string(raw))
		if _, skip := excluded[relative]; skip {
			continue
		}
		path := filepath.FromSlash(relative)
		info, err := root.Lstat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				entries = append(entries, entry{path: relative, missing: true})
				continue
			}
			return "", fmt.Errorf("inspect candidate worktree file %s: %w", relative, err)
		}
		var data []byte
		if info.Mode().IsRegular() {
			data, err = root.ReadFile(path)
		} else if info.Mode()&os.ModeSymlink != 0 {
			var target string
			target, err = root.Readlink(path)
			data = []byte(target)
		} else {
			return "", fmt.Errorf("unsupported candidate worktree entry: %s", relative)
		}
		if err != nil {
			return "", err
		}
		entries = append(entries, entry{path: relative, mode: info.Mode(), data: data})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
	digest := sha256.New()
	for _, item := range entries {
		_, _ = digest.Write([]byte(item.path))
		_, _ = digest.Write([]byte{0})
		if item.missing {
			_, _ = digest.Write([]byte("missing"))
			_, _ = digest.Write([]byte{0})
			continue
		}
		_, _ = digest.Write([]byte("present"))
		_, _ = digest.Write([]byte{0})
		_, _ = digest.Write([]byte(item.mode.String()))
		_, _ = digest.Write([]byte{0})
		contentDigest := sha256.Sum256(item.data)
		_, _ = digest.Write(contentDigest[:])
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
