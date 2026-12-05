package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"

	"github.com/pelletier/go-toml/v2"
)

const migratedOperatorHeader = "# Migrated operator selections.\n"

// This heading distinguishes the new layout from historical literal templates.
// A heading alone can never establish ownership or authorize removal.
const migratedDefaultsHeader = "# SysWarden migration defaults.\n"

// MigrationDocumentInstallProfile reads one document under the same schema as
// the runtime loader. An absent declaration has no profile authority.
func MigrationDocumentInstallProfile(relative string, content []byte) (string, error) {
	document, err := parseTOMLDocument(content, relative)
	if err != nil {
		return "", err
	}
	core, _ := document["core"].(map[string]any)
	profile, _ := core["install_profile"].(string)
	return profile, nil
}

// Version one journals pin the expected bytes, but record no creation
// identity for destination files. Reuse an exact result or create a missing
// file exclusively. Other existing destinations require operator review.
func resumeLegacyMigrationFile(directory, name string, content []byte) error {
	parent, err := openConfigDirectory(directory, false, 0)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	path := filepath.Join(directory, name)
	actual, info, err := readSecureRegularFileSnapshotBounded(parent, name, path, maximumUserModuleSize)
	if errors.Is(err, fs.ErrNotExist) {
		return writeMissingSecureFile(directory, name, content)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, content) {
		return fmt.Errorf("existing migration destination %s differs from the original transaction", name)
	}
	return revalidateOptionalSecureFile(parent, name, path, newSecureFileIdentity(actual, info))
}

// The master is loaded first. Move fallback values out of mixed modules so
// removal can retire generated configuration without editing administrator
// files. Keep the established filenames and the precedence of operator values.
func (m *Migrator) projectMigrationDocuments(master string, modules []renderedModule, explicit map[string]bool) (string, error) {
	masterDoc, err := parseTOMLDocument([]byte(master), "config.toml")
	if err != nil {
		return "", err
	}
	core, ok := masterDoc["core"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("missing generated migration master core table")
	}
	enterprise, migrateEnterprise := core["enterprise_mode"], explicit["core.enterprise_mode"]
	if migrateEnterprise {
		// The generated master contributes the legacy fallback. The next
		// module carries the exact value explicitly assigned in the flat file.
		core["enterprise_mode"] = false
	}
	baselines, err := m.renderModules(nil)
	if err != nil {
		return "", err
	}
	if len(baselines) != len(modules) {
		return "", fmt.Errorf("generated migration module inventory changed")
	}
	for i := range modules {
		module := &modules[i]
		if module.name != baselines[i].name {
			return "", fmt.Errorf("unexpected migration module %s", module.name)
		}
		if module.name == userModuleName {
			// Publication handles any existing administrator inode separately.
			if module.content != baselines[i].content {
				return "", fmt.Errorf("generated user template differs from its baseline")
			}
			module.generatedOnly = true
			module.content = migratedDefaultsHeader + module.content
			continue
		}
		relative := "modules/" + module.name
		document, err := parseTOMLDocument([]byte(module.content), relative)
		if err != nil {
			return "", err
		}
		reference, err := parseTOMLDocument([]byte(baselines[i].content), relative)
		if err != nil {
			return "", err
		}
		if migrateEnterprise && module.name == "00-core.toml" {
			coreModule, ok := document["core"].(map[string]any)
			if !ok {
				return "", fmt.Errorf("missing generated migration core module")
			}
			coreModule["enterprise_mode"] = enterprise
		}
		operator, fallback, err := partitionMigrationFields("", document, reference, explicit)
		if err != nil {
			return "", err
		}
		if len(operator) == 0 {
			module.generatedOnly = true
			module.content = migratedDefaultsHeader + module.content
			continue
		}
		if err := mergeMigrationFallbacks(masterDoc, fallback); err != nil {
			return "", err
		}
		data, err := toml.Marshal(operator)
		if err != nil {
			return "", err
		}
		// Distinguish an explicitly selected complete default set from a
		// historical byte-exact generated template during removal.
		module.content = migratedOperatorHeader + string(data)
	}
	data, err := toml.Marshal(masterDoc)
	return migratedDefaultsHeader + string(data), err
}

// Never classify a value as a fallback solely because the source key is
// absent. Its value must also agree with the renderer given no input.
func partitionMigrationFields(prefix string, document, baseline map[string]any, explicit map[string]bool) (map[string]any, map[string]any, error) {
	operator, fallback := make(map[string]any), make(map[string]any)
	for key, value := range document {
		path := prefix + key
		if child, ok := value.(map[string]any); ok {
			ref, _ := baseline[key].(map[string]any)
			chosen, defaults, err := partitionMigrationFields(path+".", child, ref, explicit)
			if err != nil {
				return nil, nil, err
			}
			if len(chosen) != 0 {
				operator[key] = chosen
			}
			if len(defaults) != 0 {
				fallback[key] = defaults
			}
		} else if explicit[path] {
			operator[key] = value
		} else if original, ok := baseline[key]; ok && reflect.DeepEqual(value, original) {
			fallback[key] = value
		} else {
			return nil, nil, fmt.Errorf("migration has no source for setting %s", path)
		}
	}
	return operator, fallback, nil
}

func mergeMigrationFallbacks(document, fallback map[string]any) error {
	for key, value := range fallback {
		current, exists := document[key]
		if !exists {
			document[key] = value
			continue
		}
		target, okTarget := current.(map[string]any)
		source, okSource := value.(map[string]any)
		if !okTarget || !okSource {
			return fmt.Errorf("migration fallback conflicts with existing master setting %s", key)
		}
		if err := mergeMigrationFallbacks(target, source); err != nil {
			return err
		}
	}
	return nil
}
