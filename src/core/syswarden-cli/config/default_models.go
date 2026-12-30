package config

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

//go:embed historical_defaults_v4028.json
var historicalDefaultModelsV4028 []byte

//go:embed historical_defaults_v4104.json
var historicalDefaultModelsV4104 []byte

// CheckModularRetirementState preserves the recoverable source and destination
// of an interrupted configuration migration before any default is retired.
func CheckModularRetirementState(outputDir string) error {
	return rejectMigrationInProgress(outputDir)
}

// DefaultModularFileModels returns the complete current default templates.
// It does not load operator data, inspect the filesystem or authorize removal
// of a modified or migrated configuration.
func DefaultModularFileModels(outputDir string) (map[string]string, error) {
	return defaultModularFileModels(outputDir, false)
}

// A flat migration can explicitly select unconfigured-v1. Only actual fresh
// staging and its ownership model receive the new disabled defaults.
func (m *Migrator) renderFreshModules(data map[string]string) ([]renderedModule, error) {
	modules, err := m.renderModules(data)
	if err != nil {
		return nil, err
	}
	for i := range modules {
		if modules[i].name == "40-integrations.toml" {
			modules[i].content, err = freshIntegrations(modules[i].content, true)
			return modules, err
		}
	}
	return nil, fmt.Errorf("fresh integration template is missing")
}

// Only materialize the prior template from trusted generated defaults.
func freshIntegrations(content string, includeCloudflare bool) (string, error) {
	section := fmt.Sprintf("\n[integrations.barracuda]\nenabled = false\nmode = %q\nmax_ttl_seconds = %d\n", barracudaObserve, barracudaMaxTTL)
	if includeCloudflare {
		section += "\n[integrations.cloudflare]\nenabled = false\nmode = 'observe'\n"
	}
	return canonicalizeGeneratedTOML(content + section)
}

// Retain the previous generated standard profile as an exact ownership model;
// changing fresh defaults must not make its unchanged files unrecognizable.
func defaultModularFileModels(outputDir string, standard bool) (map[string]string, error) {
	m := &Migrator{OutputDir: outputDir}
	data, err := m.freshDefaultConfigData()
	if err != nil {
		return nil, err
	}
	render := m.renderFreshModules
	if standard {
		render = m.renderModules
		data["SYSWARDEN_INSTALL_PROFILE"] = StandardInstallProfile
		data["SYSWARDEN_LIST_CHOICE"] = "1"
	}
	modules, err := render(data)
	if err != nil {
		return nil, err
	}
	if !standard {
		markFreshUserTemplate(modules)
	}
	master, err := m.masterConfigContent(data)
	if err != nil {
		return nil, err
	}
	models := map[string]string{"config.toml": master}
	for _, module := range modules {
		models[filepath.Join("modules", module.name)] = module.content
	}
	return models, nil
}

// DefaultModularFileVariants adds complete, byte-pinned official v4.02.8
// defaults and its already verified backend-compatibility replacement. It
// never treats arbitrary migrated or customized TOML as generated content.
func DefaultModularFileVariants(outputDir string) (map[string][]string, error) {
	current, err := DefaultModularFileModels(outputDir)
	if err != nil {
		return nil, err
	}
	standard, err := defaultModularFileModels(outputDir, true)
	if err != nil {
		return nil, err
	}
	var historical map[string]string
	if err := json.Unmarshal(historicalDefaultModelsV4028, &historical); err != nil || len(historical) != len(current) {
		return nil, fmt.Errorf("historical default template inventory is invalid")
	}
	var previous map[string]string
	if err := json.Unmarshal(historicalDefaultModelsV4104, &previous); err != nil || len(previous) != len(current) {
		return nil, fmt.Errorf("previous default template inventory is invalid")
	}
	variants := make(map[string][]string, len(current))
	for path, content := range current {
		old, exists := historical[filepath.ToSlash(path)]
		if !exists || old == "" {
			return nil, fmt.Errorf("historical default template is unavailable")
		}
		old = strings.ReplaceAll(old, "/etc/syswarden/config", outputDir)
		prior, exists := previous[filepath.ToSlash(path)]
		if !exists || prior == "" {
			return nil, fmt.Errorf("previous default template is unavailable")
		}
		variants[path] = []string{content, standard[path], old, strings.ReplaceAll(prior, "/etc/syswarden/config", outputDir)}
	}
	// These were the only two generated v1 selector/profile combinations.
	// Retain the exact old network and master bytes for bounded retirement.
	for _, model := range []map[string]string{current, standard} {
		master := strings.Replace(model["config.toml"], "schema_version = 2\n", "schema_version = 1\n", 1)
		variants["config.toml"] = append(variants["config.toml"], master)
		path := filepath.Join("modules", "10-network.toml")
		network := strings.Replace(model[path], "selector_version = 2\n", "", 1)
		network = strings.Replace(network, "list_choice = '3'\n", "list_choice = '4'\n", 1)
		variants[path] = append(variants[path], network)
	}
	path := filepath.Join("modules", historicalDefaultCoreModuleName)
	if historical[filepath.ToSlash(path)] != historicalDefaultCoreModule {
		return nil, fmt.Errorf("historical core default differs from its pinned compatibility input")
	}
	variants[path] = append(variants[path], historicalDefaultCompatibleCoreModule)
	// Normalize only the immutable historical literal with the same bounded
	// rewrite used by the supported HA compatibility migration.
	integrationPath := filepath.Join("modules", "40-integrations.toml")
	earlier, err := freshIntegrations(standard[integrationPath], false)
	if err != nil {
		return nil, err
	}
	variants[integrationPath] = append(variants[integrationPath], earlier)
	integration, found, enabled, err := rewriteTOMLBoolAssignment([]byte(historical["modules/40-integrations.toml"]), "integrations.ha", "enabled", false)
	if err != nil || !found || !enabled {
		return nil, fmt.Errorf("historical integration default cannot be normalized exactly")
	}
	integration = append(integration, []byte("\n[integrations.bunkerweb]\nenabled = false\n")...)
	variants[integrationPath] = append(variants[integrationPath], string(integration))
	// A supported cleanup of a pinned default changes its exact bytes. Derive
	// the additional recognized variants only from these immutable models.
	for _, prior := range variants[integrationPath] {
		clean, changed, err := removeRetiredReportingAssignments([]byte(prior))
		if err != nil {
			return nil, fmt.Errorf("historical integration default cannot be retired exactly: %w", err)
		}
		if changed {
			variants[integrationPath] = append(variants[integrationPath], string(clean))
		}
	}
	return variants, nil
}
