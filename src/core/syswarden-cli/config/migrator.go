package config

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
)

type Migrator struct {
	SourcePath string
	OutputDir  string
	DryRun     bool
}

func (m *Migrator) Run() error {
	if err := RefusePendingModuleEdit(m.OutputDir); err != nil {
		return err
	}
	marker, err := readMigrationMarker(m.OutputDir)
	if err != nil {
		return fmt.Errorf("read migration transaction: %w", err)
	}
	// A dry run is an observation-only operation. In particular, it must not
	// resume a published retention or secure-wipe transaction, because every
	// recovery path can rename, overwrite, unlink, or update the durable marker.
	// Reject an in-progress transaction before opening or recovering its source.
	if m.DryRun && marker != nil {
		return fmt.Errorf("dry-run cannot resume an in-progress migration transaction")
	}
	snapshot, sourceErr := openLegacySourceSnapshot(m.SourcePath)
	if sourceErr != nil {
		if marker != nil && (marker.State == migrationPublished || marker.State == migrationWipeStaged) {
			return m.recoverPublishedMigration(marker, sourceErr)
		}
		return fmt.Errorf("parse source config %s: %w", m.SourcePath, sourceErr)
	}
	defer func() { _ = snapshot.Close() }()
	if marker != nil {
		if marker.SourcePath != snapshot.path || !marker.matchesSourceIdentity(snapshot) {
			return fmt.Errorf("migration source does not match the in-progress transaction")
		}
		if marker.State == migrationPublished && marker.SecureWipe {
			if err := verifyCommittedMigrationInventory(m.OutputDir, marker); err != nil {
				return fmt.Errorf("verify published migration before secure-wipe recovery: %w", err)
			}
			if err := m.runSecureWipe(snapshot, marker); err != nil {
				return fmt.Errorf("resume secure wipe of migrated source %s: %w", m.SourcePath, err)
			}
			if err := removeMigrationMarker(m.OutputDir); err != nil {
				return fmt.Errorf("finalize recovered secure-wipe transaction: %w", err)
			}
			return nil
		}
		if marker.SourceSHA256 != snapshot.digest {
			return fmt.Errorf("migration source content does not match the in-progress transaction")
		}
	}

	oldConfig, err := parseLegacyConfig(bytes.NewReader(snapshot.content))
	if err != nil {
		return fmt.Errorf("parse source config %s: %w", m.SourcePath, err)
	}
	operatorKeys := migrationOperatorKeys(oldConfig)
	oldConfig, err = normalizeHistoricalLegacyMap(oldConfig)
	if err != nil {
		return fmt.Errorf("normalize legacy HA configuration: %w", err)
	}
	whitelistIPs, retiredWhitelistEntries := neutralizeRetiredUnspecifiedWhitelistText(
		legacyValue(oldConfig, "SYSWARDEN_WHITELIST_IPS", ""),
	)
	if len(retiredWhitelistEntries) != 0 {
		oldConfig["SYSWARDEN_WHITELIST_IPS"] = whitelistIPs
		logRetiredUnspecifiedWhitelistEntries(retiredWhitelistEntries)
	}
	modules, err := m.renderModules(oldConfig)
	if err != nil {
		return err
	}
	master, err := m.masterConfigContent(oldConfig)
	if err != nil {
		return fmt.Errorf("generate master configuration: %w", err)
	}
	separateOwnership := marker == nil || marker.Version == migrationMarkerVersion
	if separateOwnership {
		master, err = m.projectMigrationDocuments(master, modules, operatorKeys)
		if err != nil {
			return fmt.Errorf("separate migrated operator configuration: %w", err)
		}
	}
	if err := m.validateRenderedMigration(master, modules); err != nil {
		return fmt.Errorf("validate migrated configuration: %w", err)
	}
	if m.DryRun {
		return nil
	}

	if err := ensureConfigDirectory(m.OutputDir, 0750); err != nil {
		return err
	}
	if err := ensureConfigDirectory(filepath.Join(m.OutputDir, "modules"), 0750); err != nil {
		return err
	}

	artifacts, preserveUser, err := m.migrationArtifacts(master, modules, marker, separateOwnership)
	if err != nil {
		return err
	}
	if err := m.validateEffectiveMigrationArtifacts(master, artifacts); err != nil {
		return fmt.Errorf("validate effective migration artifacts: %w", err)
	}
	wipeText, err := legacyBoolText(oldConfig, "SYSWARDEN_SECURE_WIPE_CONF", false)
	if err != nil {
		return err
	}
	if marker == nil {
		device, inode, ok := fileDeviceInode(snapshot.info)
		owner, ownerOK := fileOwnerUID(snapshot.info)
		parentDevice, parentInode, parentOK := fileDeviceInode(snapshot.parentInfo)
		parentOwner, parentOwnerOK := fileOwnerUID(snapshot.parentInfo)
		if !ok || !ownerOK || !parentOK || !parentOwnerOK {
			return fmt.Errorf("capture migration source identity")
		}
		var generation [sha256.Size]byte
		if _, err := rand.Read(generation[:]); err != nil {
			return fmt.Errorf("create migration transaction generation: %w", err)
		}
		marker = &migrationMarker{
			Version:        migrationMarkerVersion,
			Generation:     hex.EncodeToString(generation[:]),
			State:          migrationPublishing,
			SourcePath:     snapshot.path,
			SourceSHA256:   snapshot.digest,
			SourceDevice:   device,
			SourceInode:    inode,
			SourceMode:     uint32(snapshot.info.Mode()),
			SourceOwner:    owner,
			ParentDevice:   parentDevice,
			ParentInode:    parentInode,
			ParentMode:     uint32(snapshot.parentInfo.Mode()),
			ParentOwner:    parentOwner,
			SecureWipe:     wipeText == "true",
			PreserveUser:   preserveUser,
			ArtifactSHA256: make(map[string]string, len(artifacts)),
		}
		for _, artifact := range artifacts {
			marker.ArtifactSHA256[artifact.relative] = digestBytes(artifact.content)
			if artifact.relative == "modules/"+userModuleName {
				marker.InitialUser = artifact.initialUser
			}
		}
		if err := writeMigrationMarker(m.OutputDir, marker, false); err != nil {
			return fmt.Errorf("start migration transaction: %w", err)
		}
	} else {
		if marker.SecureWipe != (wipeText == "true") {
			return fmt.Errorf("migration inputs changed during transaction retry")
		}
		// A validated operator write may atomically win after the first
		// publishing marker was created. While the transaction is still in its
		// publishing state, adopt that secure module and its digest instead of
		// overwriting it. Published transactions remain immutable.
		adoptPublishingUser := marker.State == migrationPublishing && preserveUser
		if marker.PreserveUser != preserveUser && !(adoptPublishingUser && !marker.PreserveUser) {
			return fmt.Errorf("migration inputs changed during transaction retry")
		}
		userRelative := filepath.ToSlash(filepath.Join("modules", userModuleName))
		markerChanged := false
		for _, artifact := range artifacts {
			digest := digestBytes(artifact.content)
			if adoptPublishingUser && artifact.relative == userRelative && artifact.preserve {
				if marker.ArtifactSHA256[artifact.relative] != digest {
					marker.ArtifactSHA256[artifact.relative] = digest
					markerChanged = true
				}
				continue
			}
			if marker.ArtifactSHA256[artifact.relative] != digest {
				return fmt.Errorf("migration artifact %s changed during transaction retry", artifact.relative)
			}
		}
		if adoptPublishingUser && !marker.PreserveUser {
			marker.PreserveUser = true
			markerChanged = true
		}
		if markerChanged {
			if err := writeMigrationMarker(m.OutputDir, marker, true); err != nil {
				return fmt.Errorf("adopt concurrent operator user module: %w", err)
			}
		}
	}

	if marker.State == migrationPublishing {
		if err := m.publishMigrationArtifacts(artifacts, marker); err != nil {
			return err
		}
		if err := verifyMigrationArtifacts(m.OutputDir, marker.ArtifactSHA256); err != nil {
			return err
		}
		if marker.Version == migrationMarkerVersion && !marker.PreserveUser {
			owned, err := migrationOwnsCurrentUserModule(m.OutputDir, marker)
			if err != nil {
				return err
			}
			// An unmarked publication, including one on an unsupported filesystem,
			// never gains retirement authority by matching the generated bytes.
			marker.PreserveUser = !owned
		}
		marker.State = migrationPublished
		if err := writeMigrationMarker(m.OutputDir, marker, true); err != nil {
			return fmt.Errorf("commit migration transaction: %w", err)
		}
		if err := migrationCommitHook(); err != nil {
			return fmt.Errorf("migration commit hook: %w", m.reopenPublishedMigration(marker, err))
		}
	}
	// The marker transition and the complete TOML inventory form one logical
	// commit. Revalidate after publishing the marker so an unexpected module or
	// artifact mutation cannot be followed by source finalization. Reopening the
	// transaction lets a bounded retry republish the generated artifacts after
	// the operator removes the unexpected module.
	if err := verifyCommittedMigrationInventory(m.OutputDir, marker); err != nil {
		return fmt.Errorf("verify committed migration before source finalization: %w", m.reopenPublishedMigration(marker, err))
	}

	if marker.SecureWipe {
		if err := m.runSecureWipe(snapshot, marker); err != nil {
			return fmt.Errorf("securely wipe migrated source %s: %w", m.SourcePath, err)
		}
	} else {
		if err := renameLegacyFile(snapshot); err != nil {
			return fmt.Errorf("retain migrated source %s: %w", m.SourcePath, err)
		}
	}
	if err := removeMigrationMarker(m.OutputDir); err != nil {
		return fmt.Errorf("finalize migration transaction: %w", err)
	}
	return nil
}

func (m *Migrator) reopenPublishedMigration(marker *migrationMarker, validationErr error) error {
	if marker == nil || marker.State != migrationPublished {
		return validationErr
	}
	marker.State = migrationPublishing
	marker.WipeStaging = ""
	if err := writeMigrationMarker(m.OutputDir, marker, true); err != nil {
		return fmt.Errorf("%v (reopen migration transaction: %w)", validationErr, err)
	}
	return validationErr
}

func (m *Migrator) runSecureWipe(snapshot *legacySourceSnapshot, marker *migrationMarker) error {
	if marker == nil || marker.State != migrationPublished || !marker.SecureWipe {
		return fmt.Errorf("secure wipe requires a published migration transaction")
	}
	return shredLegacyFile(snapshot, func(staging string) error {
		marker.State = migrationWipeStaged
		marker.WipeStaging = staging
		return writeMigrationMarker(m.OutputDir, marker, true)
	})
}

func (m *Migrator) freshDefaultConfigData() (map[string]string, error) {
	configData, err := m.ParseFromMemory(DefaultConfig)
	if err != nil {
		return nil, err
	}
	// DefaultConfig is a byte-pinned v4.02.8 compatibility input whose SaaS
	// default was enabled. New modular installations must remain opt-in without
	// rewriting that historical fixture or changing migration of operator data.
	configData["SYSWARDEN_ALLOW_SAAS_MONITORS"] = "n"
	// Apply the fresh profile only to new templates, never to operator input.
	configData["SYSWARDEN_INSTALL_PROFILE"] = UnconfiguredInstallProfile
	configData["SYSWARDEN_POLICY_MODE"] = "lists"
	for _, key := range []string{
		"SYSWARDEN_HARDENING", "APPLY_CIS_L2_HARDENING",
		"SYSWARDEN_ENABLE_GEO", "SYSWARDEN_ENABLE_ASN", "SYSWARDEN_ENABLE_L2",
		"SYSWARDEN_ARP_PROTECT", "SYSWARDEN_ENABLE_OSINT", "SYSWARDEN_ENABLE_WAAP",
		"SYSWARDEN_ENABLE_LOG_BRIDGE", "SYSWARDEN_ENABLE_DETECTION", "SYSWARDEN_ENABLE_WATCHDOG",
	} {
		configData[key] = "n"
	}
	for _, key := range []string{"SYSWARDEN_HONEYPORTS", "SYSWARDEN_BRUTEFORCE_LOGS", "SYSWARDEN_MODSEC_LOGS"} {
		configData[key] = ""
	}
	configData["SYSWARDEN_LIST_SELECTOR_VERSION"] = "2"
	configData["SYSWARDEN_LIST_CHOICE"] = ThreatListNone
	return configData, nil
}

// InitializeDefaults initializes the default modular configuration from the hardcoded DefaultConfig memory string.
func InitializeDefaults(outputDir string) error {
	if err := RefusePendingModuleEdit(outputDir); err != nil {
		return err
	}
	if err := ensureConfigDirectory(outputDir, 0750); err != nil {
		return err
	}
	if err := ensureConfigDirectory(filepath.Join(outputDir, "modules"), 0750); err != nil {
		return err
	}
	m := &Migrator{
		OutputDir: outputDir,
		DryRun:    false,
	}

	configData, err := m.freshDefaultConfigData()
	if err != nil {
		return err
	}

	if err := m.generateFreshModules(configData); err != nil {
		return err
	}

	if err := m.generateMasterConfig(configData); err != nil {
		return err
	}

	return nil
}

// EnsureDefaults initializes a fresh profile or resumes its unpublished exact
// templates. Incomplete published or customized policies require recovery.
// Existing regular files and local permissions remain untouched.
func EnsureDefaults(outputDir string) error {
	if err := RefusePendingModuleEdit(outputDir); err != nil {
		return err
	}
	if err := ensureConfigDirectory(outputDir, 0750); err != nil {
		return err
	}
	if err := rejectMigrationInProgress(outputDir); err != nil {
		return err
	}
	modulesDir := filepath.Join(outputDir, "modules")
	if err := ensureConfigDirectory(modulesDir, 0750); err != nil {
		return err
	}

	m := &Migrator{OutputDir: outputDir}
	configData, err := m.freshDefaultConfigData()
	if err != nil {
		return err
	}

	modules, err := m.renderFreshModules(configData)
	if err != nil {
		return fmt.Errorf("generate default modules: %w", err)
	}
	markFreshUserTemplate(modules)
	master, err := m.masterConfigContent(configData)
	if err != nil {
		return fmt.Errorf("generate default master configuration: %w", err)
	}
	if err := preflightMissingDefaults(outputDir, master, modules); err != nil {
		return err
	}
	for _, module := range modules {
		if err := ensureMissingConfigFile(modulesDir, module.name, []byte(module.content)); err != nil {
			return err
		}
	}
	return ensureMissingConfigFile(outputDir, "config.toml", []byte(master))
}

// ModularConfigurationComplete reports whether the complete package migration
// inventory is already present as secure regular files. It never creates or
// rewrites configuration and fails closed on an unsafe existing path.
func ModularConfigurationComplete(outputDir string) (bool, error) {
	info, err := os.Lstat(outputDir)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect modular configuration root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false, fmt.Errorf("modular configuration root is not a real directory")
	}
	root, err := openConfigDirectory(outputDir, false, 0)
	if err != nil {
		return false, fmt.Errorf("open modular configuration root: %w", err)
	}
	defer func() { _ = root.Close() }()
	if _, _, err := readSecureRegularFileSnapshot(root, "config.toml", filepath.Join(outputDir, "config.toml")); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	modulesPath := filepath.Join(outputDir, "modules")
	modules, err := openConfigDirectory(modulesPath, false, 0)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open modular configuration modules: %w", err)
	}
	defer func() { _ = modules.Close() }()
	for _, name := range []string{
		"00-core.toml",
		"10-network.toml",
		"20-security.toml",
		"30-waap.toml",
		"40-integrations.toml",
		"99-user.toml",
	} {
		if _, _, err := readSecureRegularFileSnapshot(modules, name, filepath.Join(modulesPath, name)); err != nil {
			if os.IsNotExist(err) {
				return false, nil
			}
			return false, err
		}
	}
	return true, nil
}

func ensureConfigDirectory(path string, mode os.FileMode) error {
	root, err := openConfigDirectory(path, true, mode)
	if err != nil {
		return err
	}
	info, statErr := rootDirectoryInfo(root)
	closeErr := root.Close()
	if statErr != nil {
		return fmt.Errorf("inspect configuration directory %s: %w", path, statErr)
	}
	if info.Mode().Perm()&0027 != 0 {
		return fmt.Errorf("configuration directory %s has unsafe mode %#o", path, info.Mode().Perm())
	}
	return closeErr
}

func ensureMissingConfigFile(directory, name string, content []byte) error {
	if name == "" || filepath.Base(name) != name {
		return fmt.Errorf("invalid configuration filename %q", name)
	}
	path := filepath.Join(directory, name)
	root, err := openConfigDirectory(directory, false, 0)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(name)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("configuration file %s is not a regular file", path)
		}
		if info.Mode().Perm()&0037 != 0 {
			return fmt.Errorf("configuration file %s has unsafe mode %#o", path, info.Mode().Perm())
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("inspect configuration file %s: %w", path, err)
	}
	relative := name
	if name != "config.toml" {
		relative = "modules/" + name
	}
	return publishNewGeneratedConfigFile(directory, name, relative, content)
}

// ParseFromMemory parses the legacy flat configuration format directly from a string in memory
func (m *Migrator) ParseFromMemory(content string) (map[string]string, error) {
	return parseLegacyConfig(strings.NewReader(content))
}

func parseLegacyConfig(reader io.Reader) (map[string]string, error) {
	return parseLegacyConfigKeys(reader, nil)
}

func parseLegacyConfigKeys(reader io.Reader, include func(string) bool) (map[string]string, error) {
	config := make(map[string]string)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !utf8.ValidString(line) {
			return nil, fmt.Errorf("legacy configuration contains invalid UTF-8")
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		if err := rejectFlatCombinedFeeds(key); err != nil {
			return nil, err
		}
		if include != nil && !include(key) {
			continue
		}
		// Validate the old assignment boundary, then discard both fields.
		// Never expose a retired credential in the import map or diagnostics.
		if retiredReportingLookup(key) {
			if _, err := parseLegacyValue(parts[1]); err != nil {
				return nil, errAmbiguousReporting
			}
			continue
		}
		value, err := parseLegacyValue(parts[1])
		if err != nil {
			return nil, fmt.Errorf("parse legacy key %s: %w", key, err)
		}
		if key == "SYSWARDEN_LIST_SELECTOR_VERSION" || key == "SYSWARDEN_LIST_CHOICE" {
			if _, duplicate := config[key]; duplicate {
				return nil, fmt.Errorf("duplicate legacy selector key %s", key)
			}
		}
		config[key] = value
	}
	return config, scanner.Err()
}

func parseLegacyValue(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if raw[0] != '\'' && raw[0] != '"' {
		if index := strings.Index(raw, " #"); index >= 0 {
			raw = strings.TrimSpace(raw[:index])
		}
		return raw, nil
	}

	quote := raw[0]
	escaped := false
	for index := 1; index < len(raw); index++ {
		character := raw[index]
		if quote == '"' && character == '\\' && !escaped {
			escaped = true
			continue
		}
		if character == quote && !escaped {
			remainder := strings.TrimSpace(raw[index+1:])
			if remainder != "" && !strings.HasPrefix(remainder, "#") {
				return "", fmt.Errorf("unexpected content after quoted value")
			}
			value := raw[1:index]
			if quote == '"' {
				value = unquoteLegacyDouble(value)
			}
			return value, nil
		}
		escaped = false
	}
	return "", fmt.Errorf("unterminated quoted value")
}

func unquoteLegacyDouble(value string) string {
	var result strings.Builder
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' || index+1 >= len(value) {
			result.WriteByte(value[index])
			continue
		}
		next := value[index+1]
		switch next {
		case '\\', '"', '$', '`':
			result.WriteByte(next)
			index++
		default:
			result.WriteByte('\\')
		}
	}
	return result.String()
}

type moduleGenerator struct {
	name      string
	generator func(map[string]string) (string, error)
}

type renderedModule struct {
	name          string
	content       string
	generatedOnly bool
}

func (m *Migrator) moduleGenerators() []moduleGenerator {
	return []moduleGenerator{
		{"00-core.toml", m.generateCore},
		{"10-network.toml", m.generateNetwork},
		{"20-security.toml", m.generateSecurity},
		{"30-waap.toml", m.generateWAAP},
		{"40-integrations.toml", m.generateIntegrations},
		{"99-user.toml", m.generateUser},
	}
}

func (m *Migrator) renderModules(oldConfig map[string]string) ([]renderedModule, error) {
	modules := make([]renderedModule, 0, len(m.moduleGenerators()))
	for _, generator := range m.moduleGenerators() {
		content, err := generator.generator(oldConfig)
		if err != nil {
			return nil, fmt.Errorf("generate module %s: %w", generator.name, err)
		}
		modules = append(modules, renderedModule{name: generator.name, content: content})
	}
	return modules, nil
}

func (m *Migrator) validateRenderedMigration(master string, modules []renderedModule) error {
	v := viper.New()
	v.SetConfigType("toml")
	setDefaults(v, m.OutputDir)
	masterDocument, err := parseTOMLDocument([]byte(master), "config.toml")
	if err != nil {
		return err
	}
	if err := v.MergeConfigMap(masterDocument); err != nil {
		return fmt.Errorf("parse rendered master configuration: %w", err)
	}
	for _, module := range modules {
		document, err := parseTOMLDocument([]byte(module.content), filepath.ToSlash(filepath.Join("modules", module.name)))
		if err != nil {
			return err
		}
		if err := v.MergeConfigMap(document); err != nil {
			return fmt.Errorf("parse rendered module %s: %w", module.name, err)
		}
	}
	var candidate ModularConfig
	if err := v.Unmarshal(&candidate); err != nil {
		return fmt.Errorf("decode rendered configuration: %w", err)
	}
	neutralizeRetiredUnspecifiedWhitelistConfig(&candidate)
	return validateConfig(&candidate)
}

func (m *Migrator) generateFreshModules(data map[string]string) error {
	modules, err := m.renderFreshModules(data)
	if err != nil {
		return err
	}
	for _, module := range modules {
		outputPath := filepath.Join(m.OutputDir, "modules", module.name)
		if m.DryRun {
			fmt.Printf("[DRY RUN] Would create: %s\n", outputPath)
		} else {
			if module.name == "99-user.toml" {
				if err := ensureMissingConfigFile(filepath.Dir(outputPath), filepath.Base(outputPath), []byte(module.content)); err != nil {
					return err
				}
				fmt.Printf("Preserved or created: %s\n", outputPath)
				continue
			}
			if err := writeSecureFileAtomically(filepath.Dir(outputPath), filepath.Base(outputPath), []byte(module.content)); err != nil {
				return err
			}
			fmt.Printf("Created: %s\n", outputPath)
		}
	}
	return nil
}

func (m *Migrator) generateMasterConfig(oldConfig map[string]string) error {
	content, err := m.masterConfigContent(oldConfig)
	if err != nil {
		return err
	}
	outputPath := filepath.Join(m.OutputDir, "config.toml")
	if m.DryRun {
		fmt.Printf("[DRY RUN] Would create: %s\n", outputPath)
	} else {
		if err := writeSecureFileAtomically(filepath.Dir(outputPath), filepath.Base(outputPath), []byte(content)); err != nil {
			return err
		}
		fmt.Printf("Created: %s\n", outputPath)
	}
	return nil
}

func (m *Migrator) masterConfigContent(oldConfig map[string]string) (string, error) {
	enterpriseMode, err := legacyBoolText(oldConfig, "SYSWARDEN_ENTERPRISE_MODE", false)
	if err != nil {
		return "", err
	}
	content := `# SYSWARDEN MODULAR CONFIGURATION
# Load order: 00-*.toml -> 99-*.toml
# Environment variables override: SYSWARDEN_<SECTION>_<KEY>

schema_version = 2

[core]
config_dir = ` + quoteTOML(filepath.Join(m.OutputDir, "modules")) + `
enterprise_mode = ` + enterpriseMode + `
log_level = "INFO"
`
	if oldConfig["SYSWARDEN_INSTALL_PROFILE"] == UnconfiguredInstallProfile {
		// Only the new profile carries this second marker. Keep historical and
		// standard-v1 master templates byte-for-byte unchanged.
		content += "install_profile = " + quoteTOML(UnconfiguredInstallProfile) + "\n"
	}
	return canonicalizeGeneratedTOML(content)
}

func writeSecureFileAtomically(directory, name string, content []byte) error {
	if name == "" || filepath.Base(name) != name {
		return fmt.Errorf("invalid configuration filename %q", name)
	}
	root, err := openConfigDirectory(directory, false, 0)
	if err != nil {
		return fmt.Errorf("open configuration directory: %w", err)
	}
	if info, statErr := root.Lstat(name); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		err := replaceSymlinkWithSecureFile(root, name, content)
		_ = root.Close()
		return err
	}
	expected, err := readOptionalSecureFileIdentity(root, name, filepath.Join(directory, name))
	_ = root.Close()
	if err != nil {
		return fmt.Errorf("inspect existing configuration file: %w", err)
	}
	if err := replaceSecureFileAtomicallyIfUnchanged(directory, name, content, expected); err != nil {
		return fmt.Errorf("replace configuration file atomically: %w", err)
	}
	return nil
}

func replaceSymlinkWithSecureFile(root *os.Root, name string, content []byte) error {
	randomSuffix := make([]byte, 16)
	if _, err := rand.Read(randomSuffix); err != nil {
		return fmt.Errorf("generate temporary filename: %w", err)
	}
	temporaryName := "." + name + ".tmp-" + hex.EncodeToString(randomSuffix)
	temporary, err := root.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create temporary configuration file: %w", err)
	}
	temporaryOpen := true
	defer func() {
		if temporaryOpen {
			_ = temporary.Close()
		}
		_ = root.Remove(temporaryName)
	}()
	if _, err := temporary.Write(content); err != nil {
		return fmt.Errorf("write temporary configuration file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary configuration file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary configuration file: %w", err)
	}
	temporaryOpen = false
	current, err := root.Lstat(name)
	if err != nil || current.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("destination symlink changed before atomic replacement")
	}
	if err := root.Rename(temporaryName, name); err != nil {
		return fmt.Errorf("replace destination symlink atomically: %w", err)
	}
	return syncRootDirectory(root)
}

func writeMissingSecureFile(directory, name string, content []byte) error {
	if name == "" || filepath.Base(name) != name {
		return fmt.Errorf("invalid configuration filename %q", name)
	}

	root, err := openConfigDirectory(directory, false, 0)
	if err != nil {
		return fmt.Errorf("open configuration directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	randomSuffix := make([]byte, 16)
	if _, err := rand.Read(randomSuffix); err != nil {
		return fmt.Errorf("generate temporary filename: %w", err)
	}
	temporaryName := "." + name + ".tmp-" + hex.EncodeToString(randomSuffix)
	temporary, err := root.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create temporary configuration file: %w", err)
	}
	temporaryOpen := true
	defer func() {
		if temporaryOpen {
			_ = temporary.Close()
		}
		_ = root.Remove(temporaryName)
	}()

	if _, err := temporary.Write(content); err != nil {
		return fmt.Errorf("write temporary configuration file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary configuration file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary configuration file: %w", err)
	}
	temporaryOpen = false

	// A hard link publishes the completed inode without replacing a file that
	// appeared concurrently between the initial inspection and this point.
	if err := root.Link(temporaryName, name); err != nil {
		return fmt.Errorf("publish missing configuration file: %w", err)
	}
	if err := root.Remove(temporaryName); err != nil {
		return fmt.Errorf("remove temporary configuration link: %w", err)
	}

	directoryFile, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open configuration directory for sync: %w", err)
	}
	defer func() { _ = directoryFile.Close() }()
	if err := directoryFile.Sync(); err != nil {
		return fmt.Errorf("sync configuration directory: %w", err)
	}
	return nil
}

func legacyValue(config map[string]string, key, defaultValue string, aliases ...string) string {
	for _, candidate := range append([]string{key}, aliases...) {
		if value, ok := config[candidate]; ok {
			return value
		}
	}
	return defaultValue
}

func normalizeHistoricalLegacyMap(config map[string]string) (map[string]string, error) {
	normalized := make(map[string]string, len(config)+1)
	for key, value := range config {
		normalized[key] = value
	}
	haEnabled, err := legacyBoolText(normalized, "SYSWARDEN_HA_ENABLED", false)
	if err != nil {
		return nil, err
	}
	if haEnabled != "true" {
		return normalized, nil
	}
	bunkerWebEnabled, err := legacyBoolText(normalized, "SYSWARDEN_BUNKERWEB_ENABLED", false)
	if err != nil {
		return nil, err
	}
	tokenEmpty := legacyValue(normalized, "SYSWARDEN_HA_TOKEN", "") == ""
	peersEmpty := len(strings.Fields(strings.ReplaceAll(legacyValue(normalized, "SYSWARDEN_HA_PEER_IP", ""), ",", " "))) == 0
	if tokenEmpty && peersEmpty && bunkerWebEnabled == "false" {
		normalized["SYSWARDEN_HA_ENABLED"] = "n"
		normalized["SYSWARDEN_BUNKERWEB_ENABLED"] = "n"
		return normalized, nil
	}
	if tokenEmpty != peersEmpty {
		return nil, fmt.Errorf("legacy HA configuration is partial: token and peer_ips must be configured together")
	}
	return normalized, nil
}

func legacyBoolText(config map[string]string, key string, defaultValue bool, aliases ...string) (string, error) {
	var selected *bool
	selectedKey := ""
	for _, candidate := range append([]string{key}, aliases...) {
		raw, present := config[candidate]
		if !present {
			continue
		}
		value, err := parseLegacyBoolValue(candidate, raw)
		if err != nil {
			return "", err
		}
		if selected != nil && *selected != value {
			return "", fmt.Errorf("legacy boolean aliases %s and %s conflict", selectedKey, candidate)
		}
		copy := value
		selected = &copy
		selectedKey = candidate
	}
	if selected == nil {
		return strconv.FormatBool(defaultValue), nil
	}
	return strconv.FormatBool(*selected), nil
}

func parseLegacyBoolValue(key, raw string) (bool, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	switch value {
	case "y", "yes", "true", "1":
		return true, nil
	case "", "n", "no", "false", "0":
		// The v4.02.8 parser treats an explicitly empty value as false. Keep
		// that distinction from an absent key, which may have a true default.
		return false, nil
	default:
		return false, fmt.Errorf("legacy key %s has invalid boolean value %q", key, value)
	}
}

func legacyPositiveIntText(config map[string]string, key string, defaultValue int) (string, error) {
	raw := legacyValue(config, key, strconv.Itoa(defaultValue))
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return "", fmt.Errorf("legacy key %s has invalid positive integer %q", key, raw)
	}
	return strconv.Itoa(value), nil
}

func legacyPortText(config map[string]string, key string, defaultValue int) (string, error) {
	port, err := legacyPositiveIntText(config, key, defaultValue)
	if err != nil {
		return "", err
	}
	value, _ := strconv.Atoi(port)
	if value > 65535 {
		return "", fmt.Errorf("legacy key %s has invalid port %q", key, port)
	}
	return port, nil
}

func legacyOptionalPort(config map[string]string, key, defaultValue string) (string, error) {
	raw := legacyValue(config, key, defaultValue)
	if raw == "" {
		return "", nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 65535 {
		return "", fmt.Errorf("legacy key %s has invalid port %q", key, raw)
	}
	return strconv.Itoa(value), nil
}

func legacyDurationSecondsText(config map[string]string, key string, defaultSeconds int) (string, error) {
	raw := legacyValue(config, key, strconv.Itoa(defaultSeconds))
	if seconds, err := strconv.Atoi(raw); err == nil {
		if seconds < 1 {
			return "", fmt.Errorf("legacy key %s has invalid duration %q", key, raw)
		}
		return strconv.Itoa(seconds), nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration <= 0 || duration%time.Second != 0 {
		return "", fmt.Errorf("legacy key %s has invalid whole-second duration %q", key, raw)
	}
	return strconv.FormatInt(int64(duration/time.Second), 10), nil
}

func quoteTOML(value string) string {
	var quoted strings.Builder
	quoted.WriteByte('"')
	for _, character := range value {
		switch character {
		case '\b':
			quoted.WriteString(`\b`)
		case '\t':
			quoted.WriteString(`\t`)
		case '\n':
			quoted.WriteString(`\n`)
		case '\f':
			quoted.WriteString(`\f`)
		case '\r':
			quoted.WriteString(`\r`)
		case '"':
			quoted.WriteString(`\"`)
		case '\\':
			quoted.WriteString(`\\`)
		default:
			if character < 0x20 || character == 0x7f {
				_, _ = fmt.Fprintf(&quoted, `\u%04X`, character)
			} else {
				quoted.WriteRune(character)
			}
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}

func legacySliceText(value string) string {
	if value == "" || value == "false" || value == "none" || value == "0" {
		return ""
	}
	value = strings.ReplaceAll(value, ",", " ")
	items := strings.Fields(value)
	valid := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && item != "false" && item != "none" {
			valid = append(valid, quoteTOML(item))
		}
	}
	return strings.Join(valid, ", ")
}

// canonicalizeGeneratedTOML makes the TOML library the final serializer for
// every migrated document containing operator-controlled values. Templates
// define only the fixed schema; values are quoted before parsing and are then
// emitted from the parsed representation rather than written by concatenation.
func canonicalizeGeneratedTOML(content string) (string, error) {
	var document map[string]any
	if err := toml.Unmarshal([]byte(content), &document); err != nil {
		return "", fmt.Errorf("parse generated TOML: %w", err)
	}
	encoded, err := toml.Marshal(document)
	if err != nil {
		return "", fmt.Errorf("serialize generated TOML: %w", err)
	}
	return string(encoded), nil
}

func (m *Migrator) generateCore(oldConfig map[string]string) (string, error) {
	profile := legacyValue(oldConfig, "SYSWARDEN_INSTALL_PROFILE", "")
	if profile != "" && profile != StandardInstallProfile && profile != UnconfiguredInstallProfile {
		return "", fmt.Errorf("unsupported installation profile")
	}
	profileLine := ""
	if profile != "" {
		profileLine = "install_profile = " + quoteTOML(profile) + "\n"
	}
	hardening, err := legacyBoolText(oldConfig, "SYSWARDEN_HARDENING", false)
	if err != nil {
		return "", err
	}
	cisL2, err := legacyBoolText(oldConfig, "APPLY_CIS_L2_HARDENING", false, "SYSWARDEN_CIS_L2")
	if err != nil {
		return "", err
	}
	secureWipe, err := legacyBoolText(oldConfig, "SYSWARDEN_SECURE_WIPE_CONF", false)
	if err != nil {
		return "", err
	}
	sshPort, err := legacyOptionalPort(oldConfig, "SYSWARDEN_SSH_PORT", "")
	if err != nil {
		return "", err
	}
	firewallBackend, err := migratedFirewallBackend(oldConfig)
	if err != nil {
		return "", err
	}
	content := `# [00] CORE SYSTEM CONFIGURATION
# Priority: 00 (loaded first, lowest precedence)

[core]
` + profileLine + `# "keep" preserves the operator-managed frontend, performs no service transition and refuses active or enabled iptables services.
# "nftables" requires an enabled and active nftables.service with firewalld, UFW, iptables-services and netfilter-persistent inactive and disabled.
# "iptables" is retained for legacy parsing only and is rejected by operational policy mutations.
firewall_backend = ` + quoteTOML(firewallBackend) + `

# Boolean values: true or false (no quotes)
hardening_enabled = ` + hardening + `
cis_l2_hardening = ` + cisL2 + `
secure_wipe_conf = ` + secureWipe + `

# SSH Port string (e.g. "2222")
ssh_port = ` + quoteTOML(sshPort) + `
`
	return canonicalizeGeneratedTOML(content)
}

func migratedFirewallBackend(oldConfig map[string]string) (string, error) {
	legacyBackend := legacyValue(oldConfig, "SYSWARDEN_FIREWALL_BACKEND", "keep")
	mappedBackend := legacyBackend
	switch legacyBackend {
	case "firewalld":
		mappedBackend = "keep"
	case "keep", "nftables", "iptables":
	default:
		return "", fmt.Errorf("unsupported legacy firewall backend %q", legacyBackend)
	}
	wireGuardEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_WG", false)
	if err != nil {
		return "", err
	}
	if wireGuardEnabled == "true" && mappedBackend != "nftables" {
		return "", fmt.Errorf(
			"legacy firewall backend %q maps to %q, but enabled WireGuard requires nftables; select nftables or disable WireGuard before migration",
			legacyBackend,
			mappedBackend,
		)
	}
	return mappedBackend, nil
}

func (m *Migrator) generateNetwork(oldConfig map[string]string) (string, error) {
	choice, err := flatThreatListChoice(oldConfig)
	if err != nil {
		return "", err
	}
	osint, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_OSINT", true)
	if err != nil {
		return "", err
	}
	whitelistInfra, err := legacyBoolText(oldConfig, "SYSWARDEN_WHITELIST_INFRA", true)
	if err != nil {
		return "", err
	}
	geoEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_GEO", true)
	if err != nil {
		return "", err
	}
	asnEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_ASN", true)
	if err != nil {
		return "", err
	}
	allowMonitors, err := legacyBoolText(oldConfig, "SYSWARDEN_ALLOW_SAAS_MONITORS", false, "SYSWARDEN_ALLOW_MONITORS")
	if err != nil {
		return "", err
	}
	useSpamhaus, err := legacyBoolText(oldConfig, "SYSWARDEN_USE_SPAMHAUS", false)
	if err != nil {
		return "", err
	}
	wireguardEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_WG", false)
	if err != nil {
		return "", err
	}
	wireguardPort, err := legacyOptionalPort(oldConfig, "SYSWARDEN_WG_PORT", "")
	if err != nil {
		return "", err
	}

	geoListStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_GEO_CODES", ""))
	asnListStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_ASN_LIST", ""))
	geoAllowedStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_GEO_ALLOWED", ""))
	asnAllowedStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_ASN_ALLOWED", ""))
	lanListStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_LAN_SUBNETS", ""))
	whitelistIPs, _ := neutralizeRetiredUnspecifiedWhitelistText(
		legacyValue(oldConfig, "SYSWARDEN_WHITELIST_IPS", ""),
	)
	whitelistIPsStr := legacySliceText(whitelistIPs)

	content := `# [10] NETWORK & THREAT INTELLIGENCE
# Priority: 10

[network]
policy_mode = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_POLICY_MODE", "host")) + `
# Boolean values: true or false (no quotes)
whitelist_infra = ` + whitelistInfra + `

# Arrays MUST be formatted with brackets, quotes, and commas.
# Example: ["10.0.0.0/8", "192.168.1.0/24"]
lan_subnets = [` + lanListStr + `]
whitelist_ips = [` + whitelistIPsStr + `]

# String (e.g. "eth0,ens33")
interfaces = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_INTERFACES", "")) + `

[network.geo]
enabled = ` + geoEnabled + `
# Format requires quotes (ISO 3166-1 alpha-2): ["ru", "cn", "fr"]
blocked_countries = [` + geoListStr + `]
allowed_countries = [` + geoAllowedStr + `]

[network.asn]
enabled = ` + asnEnabled + `
# Format requires quotes: ["AS1234", "AS5678"]
blocked_asns = [` + asnListStr + `]
allowed_asns = [` + asnAllowedStr + `]

[network.saas]
allow_monitors = ` + allowMonitors + `

[network.blocklists]
# Threat Intel Data-Shield lists configuration
# Choices: 1=Standard Data-Shield, 2=Custom feeds, 3=No lists
selector_version = 2
list_choice = ` + quoteTOML(choice) + `
custom_url = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_CUSTOM_URL", "")) + `
custom_url_ipv6 = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_CUSTOM_URL_IPV6", "")) + `
custom_hash = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_CUSTOM_HASH", "")) + `
custom_hash_ipv6 = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_CUSTOM_HASH_IPV6", "")) + `
use_spamhaus = ` + useSpamhaus + `
# Retained for compatibility; managed lists use Data-Shield only.
osint_enabled = ` + osint + `

[network.wireguard]
enabled = ` + wireguardEnabled + `
port = ` + quoteTOML(wireguardPort) + `
subnet = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WG_SUBNET", "")) + `
`
	return canonicalizeGeneratedTOML(content)
}

func (m *Migrator) generateSecurity(oldConfig map[string]string) (string, error) {
	watchdog, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_WATCHDOG", true)
	if err != nil {
		return "", err
	}
	detection, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_DETECTION", true)
	if err != nil {
		return "", err
	}
	enableL2, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_L2", false)
	if err != nil {
		return "", err
	}
	arpProtect, err := legacyBoolText(oldConfig, "SYSWARDEN_ARP_PROTECT", false)
	if err != nil {
		return "", err
	}
	lanMode, err := legacyBoolText(oldConfig, "SYSWARDEN_LAN_MODE", false)
	if err != nil {
		return "", err
	}
	honeyPortsStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_HONEYPORTS", ""))

	content := `# [20] SECURITY & COMPLIANCE
# Priority: 20

[security]
detection_enabled = ` + detection + `
# Format requires quotes: ["6379", "23"]
honeyports = [` + honeyPortsStr + `]

[security.l2]
enable_l2 = ` + enableL2 + `
arp_protect = ` + arpProtect + `
lan_mode = ` + lanMode + `

[security.compliance]
enable_watchdog = ` + watchdog + `
check_interval = "24h"
`
	return canonicalizeGeneratedTOML(content)
}

func (m *Migrator) generateWAAP(oldConfig map[string]string) (string, error) {
	enabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_WAAP", true)
	if err != nil {
		return "", err
	}
	bridge, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_LOG_BRIDGE", true)
	if err != nil {
		return "", err
	}
	enforcementMode := legacyValue(oldConfig, "SYSWARDEN_ENFORCEMENT_MODE", "enforcing")
	if enforcementMode != "enforcing" && enforcementMode != "audit" {
		return "", fmt.Errorf("legacy key SYSWARDEN_ENFORCEMENT_MODE has invalid mode %q", enforcementMode)
	}
	threshold, err := legacyPositiveIntText(oldConfig, "SYSWARDEN_BRUTEFORCE_THRESHOLD", 5)
	if err != nil {
		return "", err
	}
	window, err := legacyDurationSecondsText(oldConfig, "SYSWARDEN_BRUTEFORCE_WINDOW", 60)
	if err != nil {
		return "", err
	}

	content := `# [30] WAAP (Web Application & API Protection)
# Priority: 30

[waap]
enabled = ` + enabled + `
log_bridge_enabled = ` + bridge + `
# Modes: "enforcing", "audit"
enforcement_mode = ` + quoteTOML(enforcementMode) + `
bruteforce_logs = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_BRUTEFORCE_LOGS", "auto")) + `
bruteforce_threshold = ` + threshold + `
bruteforce_window_seconds = ` + window + `
modsec_logs = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_MODSEC_LOGS", "")) + `
# Original syslog executable=UID grants require trusted kernel metadata.
# No source is enrolled automatically during migration.
trusted_syslog_producers = ""
# Exact non-root path=UID grants for the secure core follower, empty by default.
trusted_log_producers = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_TRUSTED_LOG_PRODUCERS", "")) + `
`
	return canonicalizeGeneratedTOML(content)
}

func (m *Migrator) generateIntegrations(oldConfig map[string]string) (string, error) {
	haEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_HA_ENABLED", false)
	if err != nil {
		return "", err
	}
	haPeerPort, err := legacyPortText(oldConfig, "SYSWARDEN_HA_PEER_PORT", 62026)
	if err != nil {
		return "", err
	}
	siemEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_SIEM_ENABLED", false)
	if err != nil {
		return "", err
	}
	siemPort, err := legacyOptionalPort(oldConfig, "SYSWARDEN_SIEM_PORT", "6514")
	if err != nil {
		return "", err
	}
	webhookEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_WEBHOOK", false)
	if err != nil {
		return "", err
	}
	bunkerWebEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_BUNKERWEB_ENABLED", false)
	if err != nil {
		return "", err
	}
	wazuhEnabled, err := legacyBoolText(oldConfig, "SYSWARDEN_ENABLE_WAZUH", false)
	if err != nil {
		return "", err
	}
	wazuhCommPort, err := legacyOptionalPort(oldConfig, "SYSWARDEN_WAZUH_COMM_PORT", "1514")
	if err != nil {
		return "", err
	}
	wazuhEnrollPort, err := legacyOptionalPort(oldConfig, "SYSWARDEN_WAZUH_ENROLL_PORT", "1515")
	if err != nil {
		return "", err
	}

	peerIPsStr := legacySliceText(legacyValue(oldConfig, "SYSWARDEN_HA_PEER_IP", ""))

	content := `# [40] INTEGRATIONS & NOTIFICATIONS
# Priority: 40

[integrations.ha]
enabled = ` + haEnabled + `
# IPs and CIDRs require quotes: ["10.0.0.1", "10.20.30.0/29"]
# Exact IPs are outbound sync destinations; CIDRs authorize inbound peers only.
peer_ips = [` + peerIPsStr + `]
peer_port = ` + haPeerPort + `
# Optional comma-separated API ingress interfaces in one existing firewalld zone.
# Independent of network.interfaces; empty requires a unique interface-bound zone.
firewalld_interfaces = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_HA_FIREWALLD_INTERFACES", "")) + `

# HA Shared Secret Token for API Authentication (Required when enabled; must be identical on all nodes)
# Generate a secure token using: openssl rand -hex 32
token = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_HA_TOKEN", "")) + `

# HA v2 is an explicit two-node runtime contract. Legacy migration never
# enables it automatically; provision the attested files before opting in.
v2_enabled = false
cluster_id = ""
epoch = 0
node_id = ""
peer_id = ""
role = ""
v2_secret_file = ""
tls_cert_file = ""
tls_key_file = ""
tls_ca_file = ""
peer_tls_name = ""
peer_cert_sha256 = []
state_file = "/var/lib/syswarden/ha/replication-v2.json"
transaction_file = "/var/lib/syswarden/ha/replication-v2.wal.json"
heartbeat_interval_seconds = 2
heartbeat_timeout_seconds = 10
request_timeout_seconds = 5

[integrations.siem]
enabled = ` + siemEnabled + `
ip = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_SIEM_IP", "")) + `
port = ` + quoteTOML(siemPort) + `
protocol = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_SIEM_PROTO", "tls")) + `
tls_ca = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_SIEM_TLS_CA", "/etc/ssl/certs/ca-certificates.crt")) + `

[integrations.webhooks]
enabled = ` + webhookEnabled + `
discord_url = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WEBHOOK_URL_DISCORD", "")) + `
teams_url = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WEBHOOK_URL_TEAMS", "")) + `
slack_url = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WEBHOOK_URL_SLACK", "")) + `

[integrations.bunkerweb]
# Enables the enriched BunkerWeb TTL and provenance contract over authenticated HA.
enabled = ` + bunkerWebEnabled + `
# Authorized BunkerWeb scheduler source IPs or bounded CIDRs. HA v2 does not
# reuse integrations.ha.peer_ips for scheduler authorization.
scheduler_ips = []

[integrations.wazuh]
enabled = ` + wazuhEnabled + `
ip = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WAZUH_IP", "")) + `
name = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WAZUH_NAME", "")) + `
group = ` + quoteTOML(legacyValue(oldConfig, "SYSWARDEN_WAZUH_GROUP", "default")) + `
comm_port = ` + quoteTOML(wazuhCommPort) + `
enroll_port = ` + quoteTOML(wazuhEnrollPort) + `
`
	return canonicalizeGeneratedTOML(content)
}

func (m *Migrator) generateUser(oldConfig map[string]string) (string, error) {
	return `# [99] USER CUSTOM OVERRIDES
# Priority: 99 (highest - overrides all other modules)
# 
# This configuration file (99-user.toml) has absolute priority.
# Any value defined here will override defaults or values defined in other
# modules (00-core.toml to 40-integrations.toml).
# Use this file to customize your SysWarden environment without modifying
# the other files, which might be updated by the application.
#
# NOTE: Everything below is commented out by default. Remove the '#' to activate an override.
# Arrays MUST be formatted with brackets, quotes, and commas. Example: ["value1", "value2"]
# 
# [network.geo]
# blocked_countries = ["ru", "cn"]
#
# [waap]
# bruteforce_threshold = 3
`, nil
}
