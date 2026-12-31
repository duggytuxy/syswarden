package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syswarden-cli/pkg/sshselection"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
	"golang.org/x/sys/unix"
)

// The v4 names are recognized only to discard a legacy input, refuse a live
// value or migrate an existing protected document. No secret enters Config.
const retiredReporter = "abuseipdb"

var (
	reportingSeparators   = strings.NewReplacer(".", "_", "-", "_")
	errRetiredReporting   = errors.New("retired reporting settings require explicit configuration migration")
	errAmbiguousReporting = errors.New("retired reporting settings are ambiguous, preserve the original and review locally")
)

func retiredReportingLegacyKey(key string) bool {
	return strings.EqualFold(key, "SYSWARDEN_ENABLE_ABUSE") || strings.EqualFold(key, "SYSWARDEN_ABUSE_API_KEY")
}

func retiredReportingLookup(key string) bool {
	// Viper lowercases TOML keys before lookup. Apply that normalization
	// before the environment fold, including non-ASCII case mappings.
	key = reportingSeparators.Replace(strings.ToUpper(strings.ToLower(key)))
	key = strings.TrimPrefix(key, "SYSWARDEN_")
	return retiredReportingLegacyKey("SYSWARDEN_"+key) || key == "INTEGRATIONS_ABUSEIPDB" ||
		strings.HasPrefix(key, "INTEGRATIONS_ABUSEIPDB_")
}

func requireInertLegacyReporting(key, raw string) error {
	value, err := parseLegacyValue(raw)
	if err != nil {
		return errRetiredReporting
	}
	if strings.EqualFold(key, "SYSWARDEN_ENABLE_ABUSE") {
		if enabled, err := parseLegacyBoolValue(key, value); err != nil || enabled {
			return errRetiredReporting
		}
	} else if value != "" {
		return errRetiredReporting
	}
	return nil
}

// Viper folds case and interprets dotted paths. Only the exact nested v4
// table can authorize a rewrite. Reject lookalikes and unknown descendants
// without echoing administrator-controlled names or values.
func retiredReportingTable(doc map[string]any) (map[string]any, error) {
	var result map[string]any
	for section, raw := range doc {
		if retiredReportingLookup(section) {
			return nil, errAmbiguousReporting
		}
		if strings.ToLower(section) != "integrations" && !strings.EqualFold(section, "integrations") {
			continue
		}
		integrations, ok := raw.(map[string]any)
		if !ok || section != "integrations" {
			return nil, errAmbiguousReporting
		}
		for name, field := range integrations {
			if !retiredReportingLookup(section + "." + name) {
				continue
			}
			table, ok := field.(map[string]any)
			if !ok || name != retiredReporter {
				return nil, errAmbiguousReporting
			}
			for key, value := range table {
				switch key {
				case "enabled":
					_, ok = value.(bool)
				case "api_key":
					_, ok = value.(string)
				default:
					return nil, errAmbiguousReporting
				}
				if !ok {
					return nil, errAmbiguousReporting
				}
			}
			result = table
		}
	}
	return result, nil
}

func requireInertReporting(doc map[string]any) error {
	table, err := retiredReportingTable(doc)
	if err != nil {
		return err
	}
	if table == nil {
		return nil
	}
	// Historical disabled templates must remain inspectable for compatibility.
	// Do not expose them as supported keys or accept credentials while disabled.
	if table["enabled"] == true || (table["api_key"] != nil && table["api_key"] != "") {
		return errRetiredReporting
	}
	delete(doc["integrations"].(map[string]any), retiredReporter)
	return nil
}

// ReviewRetiredReportingConfiguration checks every input without publishing
// changes. Execution always acquires and validates its own fresh snapshot.
func ReviewRetiredReportingConfiguration(configDir string) error {
	return retireReportingConfiguration(context.Background(), configDir, false, nil)
}

// RemoveRetiredReportingConfiguration consumes explicit migration authority.
// Each edit is an atomic replacement of an independently verified original.
// Retrying after interruption plans only the remaining historical assignments.
func RemoveRetiredReportingConfiguration(configDir string) error {
	return retireReportingConfiguration(context.Background(), configDir, true, nil)
}

// RemoveRetiredReportingConfigurationWithPreflight rechecks the caller's
// read-only lifecycle controls around each exchange under publication custody.
func RemoveRetiredReportingConfigurationWithPreflight(ctx context.Context, configDir string, preflight func() error) error {
	if ctx == nil || preflight == nil {
		return errors.New("reporting migration requires context and an active lifecycle check")
	}
	return retireReportingConfiguration(ctx, configDir, true, preflight)
}

func retireReportingConfiguration(ctx context.Context, root string, publish bool, preflight func() error) (result error) {
	userModuleWriteMu.Lock()
	defer userModuleWriteMu.Unlock()
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("configuration migration requires an absolute canonical directory")
	}
	// Automatic cleanup can run before the modular root exists. An explicit
	// migration or review must still find the complete installed policy,
	// including on a retry after the last exchange.
	automatic := publish && preflight == nil
	if _, err := os.Lstat(root); automatic && errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}

	snapshot, _, err := captureModuleInputs(root, userTOMLTarget(), nil)
	if err != nil {
		return err
	}
	if err := snapshot.requireEditOwnership(os.Geteuid()); err != nil {
		return err
	}
	if err := snapshot.requireEditRecoveryMetadata(); err != nil {
		return err
	}

	type replacement struct {
		target  tomlEditTarget
		content []byte
	}
	var plan []replacement
	if err := snapshot.visitSources(root, func(relative string, content []byte) error {
		updated, changed, err := removeRetiredReportingAssignments(content)
		if err != nil || !changed {
			return err
		}
		if relative == sshselection.ModulePath {
			return errors.New("reporting migration cannot modify the dedicated SSH selection")
		}
		if _, err := parseTOMLDocument(updated, relative); err != nil {
			return errAmbiguousReporting
		}
		target := tomlEditTarget{relative: relative, name: filepath.Base(relative), master: relative == "config.toml"}
		if DeclaresMigrationDefaults(content) {
			return errors.New("preserve the generated migration default for original recovery")
		}
		original, err := openReportingOriginal(root, target, snapshot.identity(target))
		if err != nil {
			return err
		}
		if err := original.Close(); err != nil {
			return err
		}
		plan = append(plan, replacement{target, updated})
		return nil
	}); err != nil {
		return err
	}

	if err := refuseRetainedReportingStages(root); err != nil {
		return err
	}
	if automatic && len(plan) == 0 {
		return snapshot.revalidate(root, false, nil)
	}
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if preflight != nil {
			if err := preflight(); err != nil {
				return err
			}
		}
		// The projected restart uses only TOML. Recheck that assumption
		// after each lifecycle callback while rollback is still possible.
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := rejectActivationPolicyEnvironment(); err != nil {
			return errors.New("retired reporting migration requires TOML-only configuration")
		}
		if err := RefusePendingModuleEdit(root); err != nil {
			return err
		}
		if err := VerifyNativeUpdateDebt(ctx); err != nil {
			return err
		}
		// Do not invalidate an existing approval or its recovery transaction.
		if root == "/etc/syswarden/config" {
			store, err := productionActivationStore()
			if err != nil {
				return err
			}
			anchor, _, _, err := observeAbsentActivationStore(store)
			if err != nil {
				return err
			}
			return anchor.Close()
		}
		return nil
	}
	verify := func() error {
		if err := guard(); err != nil {
			return err
		}
		return snapshot.revalidate(root, false, nil)
	}
	if err := verify(); err != nil {
		return err
	}
	if err := refuseRetainedReportingStages(root); err != nil {
		return err
	}
	if err := requireCompleteActivationPolicy(snapshot); err != nil {
		return err
	}
	// A syntactically valid replacement may still leave a policy that
	// cannot reload. Check the entire projected inventory before the first
	// exchange, including unmodified modules and later overrides. Never
	// return validator details that could contain private values.
	projected := make(map[string][]byte, len(plan))
	for _, edit := range plan {
		projected[edit.target.relative] = edit.content
	}
	if err := validateReportingRestart(root, snapshot, projected); err != nil {
		return errors.New("retired reporting migration requires a valid merged policy, review the active configuration privately")
	}
	if !publish || len(plan) == 0 {
		if err := verify(); err != nil {
			return err
		}
		return refuseRetainedReportingStages(root)
	}
	if err := snapshot.revalidate(root, false, nil); err != nil {
		return err
	}
	lease, err := holdConfigurationPublication(root, snapshot.configRootInfo)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	for _, edit := range plan {
		target := edit.target
		after := func() error {
			if err := guard(); err != nil {
				return err
			}
			return snapshot.revalidateTarget(root, target, edit.content)
		}
		if err := publishReportingReplacement(root, target, edit.content, snapshot.identity(target), verify, after); err != nil {
			return err
		}
		next, content, err := captureModuleInputs(root, target, nil)
		if err != nil {
			return err
		}
		if !sameRecoveryOtherInputs(snapshot, next, target) || !bytes.Equal(content, edit.content) {
			return errors.New("configuration changed during reporting migration")
		}
		if err := next.requireEditRecoveryMetadata(); err != nil {
			return err
		}
		snapshot = next
	}
	if err := verify(); err != nil {
		return err
	}
	return refuseRetainedReportingStages(root)
}

// The v4.02.8 integration template also carried a historical HA default.
// Check the same source eligibility as an inspection on the cleaned bytes.
// Only an ordinary load can perform the separate HA compatibility edit.
func validateReportingRestart(root string, snapshot *mergedConfigSnapshot, projected map[string][]byte) error {
	merged, err := readMergedPolicy(root, snapshot, projected)
	if err != nil {
		return err
	}
	if historicalDefaultHAState(merged) {
		var sources []modularConfigSource
		if err := snapshot.visitSources(root, func(relative string, raw []byte) error {
			if replacement, changed := projected[relative]; changed {
				raw = replacement
			}
			sources = append(sources, modularConfigSource{relative: relative, content: raw})
			return nil
		}); err != nil {
			return err
		}
		if err := normalizeHistoricalModularHA(merged, sources, false); err != nil {
			return err
		}
	}
	return validateConfig(merged)
}

// An interrupted exchange can leave the original, potentially sensitive
// input under a private staging name. A name alone cannot authorize removal.
// Check both locations even when the active configuration is already clean.
func refuseRetainedReportingStages(root string) error {
	return refuseOtherReportingStages(root, "")
}

func refuseOtherReportingStages(root, active string) error {
	for _, parent := range []string{root, filepath.Join(root, "modules")} {
		dir, err := openConfigDirectory(parent, false, 0)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		defer dir.Close()
		file, err := dir.Open(".")
		if err != nil {
			return err
		}
		defer file.Close()
		for {
			names, readErr := file.Readdirnames(128)
			for _, name := range names {
				if len(name) <= 32 || !strings.HasPrefix(name, ".") || filepath.Join(parent, name) == active {
					continue
				}
				prefix, suffix := name[:len(name)-32], name[len(name)-32:]
				if strings.HasSuffix(prefix, ".toml.tmp-") && isLowerHex(suffix, 32) {
					return errors.New("preserve the pending configuration stage and review its origin before retirement")
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return readErr
			}
		}
	}
	return nil
}

// Replacing a file cannot transfer an earlier creation receipt. A generated
// migration default must retain its original recovery path, even on a
// filesystem that cannot expose its generation. Historical v4 templates
// without a receipt use the independently pinned exact variants.
func openReportingOriginal(root string, target tomlEditTarget, expected *secureFileIdentity) (*os.File, error) {
	parent, err := openConfigDirectory(target.directory(root), false, 0)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	file, err := parent.OpenFile(target.name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	current, err := file.Stat()
	if err != nil || expected == nil || !sameSecureFileMetadata(expected.info, current) {
		return nil, errors.Join(errors.New("configuration origin changed before reporting retirement"), file.Close())
	}
	if err := requireUnmarkedReportingOriginal(file); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

func requireUnmarkedReportingOriginal(file *os.File) error {
	// Even an unrecognized role or malformed witness must survive. A verifier
	// limited to known generated filenames cannot establish its absence.
	_, err := unix.Fgetxattr(int(file.Fd()), migrationOriginAttribute, nil)
	if !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.EOPNOTSUPP) {
		return errors.New("preserve the original configuration creation evidence for recovery")
	}
	return nil
}

// Keep the original open through exchange. Its name now refers to the
// replacement and rename can change ctime. Check the original inode again
// after the final lifecycle callback while rollback is still possible.
func publishReportingReplacement(root string, target tomlEditTarget, content []byte, expected *secureFileIdentity, before, after func() error) error {
	original, err := openReportingOriginal(root, target, expected)
	if err != nil {
		return err
	}
	check := func(validate func() error) func() error {
		return func() error {
			if err := validate(); err != nil {
				return err
			}
			return requireUnmarkedReportingOriginal(original)
		}
	}
	err = replaceReportingFile(root, target, content, expected, check(before), check(after))
	return errors.Join(err, original.Close())
}

func removeRetiredReportingAssignments(content []byte) ([]byte, bool, error) {
	var before map[string]any
	if err := toml.Unmarshal(content, &before); err != nil {
		return nil, false, errAmbiguousReporting
	}
	table, err := retiredReportingTable(before)
	if err != nil || table == nil {
		return content, false, err
	}
	spans, err := retiredReportingSpans(content)
	if err != nil || len(spans) == 0 {
		return nil, false, errAmbiguousReporting
	}
	next := make([]byte, 0, len(content))
	offset := 0
	for _, span := range spans {
		if span.start < offset || span.end <= span.start || span.end > len(content) {
			return nil, false, errAmbiguousReporting
		}
		next = append(next, content[offset:span.start]...)
		offset = span.end
	}
	next = append(next, content[offset:]...)
	delete(before["integrations"].(map[string]any), retiredReporter)
	var after map[string]any
	if err := toml.Unmarshal(next, &after); err != nil {
		return nil, false, errAmbiguousReporting
	}
	for _, doc := range []map[string]any{before, after} {
		if section, ok := doc["integrations"].(map[string]any); ok && len(section) == 0 {
			delete(doc, "integrations")
		}
	}
	if (len(before) != 0 || len(after) != 0) && !reflect.DeepEqual(before, after) {
		return nil, false, errAmbiguousReporting
	}
	return next, true, nil
}

func retiredReportingSpans(content []byte) ([]retiredWebTUISpan, error) {
	var parser unstable.Parser
	parser.Reset(content)
	var table []string
	var spans []retiredWebTUISpan
	for parser.NextExpression() {
		node := parser.Expression()
		first := int(firstTOMLKeyOffset(node))
		last := first
		switch node.Kind {
		case unstable.Table, unstable.ArrayTable:
			table = tomlNodeKey(node)
			if !equalTOMLPath(table, "integrations", retiredReporter) {
				continue
			}
		case unstable.KeyValue:
			path := append(append([]string(nil), table...), tomlNodeKey(node)...)
			value := node.Value()
			if equalTOMLPath(path, "integrations") && value.Kind == unstable.InlineTable {
				inline, err := retiredReportingInlineSpans(content, value)
				if err != nil || len(inline) == 0 {
					return nil, errAmbiguousReporting
				}
				spans = append(spans, inline...)
				continue
			}
			if !equalTOMLPath(path, "integrations", retiredReporter) &&
				!equalTOMLPath(path, "integrations", retiredReporter, "enabled") &&
				!equalTOMLPath(path, "integrations", retiredReporter, "api_key") {
				continue
			}
			if value.Kind == unstable.InlineTable {
				close, _, err := scanTOMLInlineTable(content, int(value.Raw.Offset))
				if err != nil {
					return nil, errAmbiguousReporting
				}
				last = close + 1
			} else {
				last = int(value.Raw.Offset) + int(value.Raw.Length)
			}
		default:
			continue
		}
		if first < 0 || last < first || last > len(content) {
			return nil, errAmbiguousReporting
		}
		start := bytes.LastIndexByte(content[:first], '\n') + 1
		end := len(content)
		if i := bytes.IndexByte(content[last:], '\n'); i >= 0 {
			end = last + i + 1
		}
		spans = append(spans, retiredWebTUISpan{start, end})
	}
	return spans, parser.Error()
}

// The typed document has already established the exact retired table.
// Dotted fields inside an inline parent may be separated by unrelated
// assignments. Remove adjacent retired fields as one run so a comma
// shared by two deleted entries cannot consume the next assignment.
func retiredReportingInlineSpans(content []byte, table *unstable.Node) ([]retiredWebTUISpan, error) {
	closeAt, commas, err := scanTOMLInlineTable(content, int(table.Raw.Offset))
	if err != nil {
		return nil, errAmbiguousReporting
	}
	type entry struct {
		start  int
		remove bool
	}
	var entries []entry
	children := table.Children()
	for children.Next() {
		child := children.Node()
		if child.Kind != unstable.KeyValue {
			return nil, errAmbiguousReporting
		}
		key := tomlNodeKey(child)
		remove := equalTOMLPath(key, retiredReporter) ||
			equalTOMLPath(key, retiredReporter, "enabled") ||
			equalTOMLPath(key, retiredReporter, "api_key")
		entries = append(entries, entry{int(firstTOMLKeyOffset(child)), remove})
	}
	if len(entries) != len(commas)+1 {
		return nil, errAmbiguousReporting
	}
	var spans []retiredWebTUISpan
	for i := 0; i < len(entries); i++ {
		if !entries[i].remove {
			continue
		}
		first := i
		for i+1 < len(entries) && entries[i+1].remove {
			i++
		}
		start, end := entries[first].start, closeAt
		if i < len(commas) {
			end = commas[i] + 1
		} else if first > 0 {
			start = commas[first-1]
		}
		spans = append(spans, retiredWebTUISpan{start, end})
	}
	return spans, nil
}
