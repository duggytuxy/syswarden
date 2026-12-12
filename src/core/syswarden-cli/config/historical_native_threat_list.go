package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
)

const historicalActiveSelectorGuidance = "While SysWarden 4.10.4 is active, use historical choice 1 for Standard, 3 for independent Custom feeds with matching SHA-256 values, or 4 for No lists"

func historicalNativeSelectorError(err error) error {
	if errors.Is(err, ErrRetiredCriticalList) {
		return fmt.Errorf("%w. %s", ErrRetiredCriticalList, historicalActiveSelectorGuidance)
	}
	return err
}

// CheckHistoricalNativeThreatList reads the same active configuration source as
// the historical CLI. It does not publish an effective configuration or policy.
func CheckHistoricalNativeThreatList(ctx context.Context, modularRoot, legacyPath string) error {
	if ctx == nil {
		return errors.New("historical threat-list admission requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	modules := filepath.Join(modularRoot, "modules")
	info, err := os.Lstat(modules)
	if errors.Is(err, os.ErrNotExist) {
		source, err := openLegacySourceSnapshot(legacyPath)
		if err != nil {
			return err
		}
		defer func() { _ = source.Close() }()
		values, err := parseLegacyConfigKeys(bytes.NewReader(source.content), func(key string) bool {
			switch key {
			case "SYSWARDEN_LIST_CHOICE", "SYSWARDEN_LIST_SELECTOR_VERSION", "SYSWARDEN_CUSTOM_URL", "SYSWARDEN_CUSTOM_URL_IPV6", "SYSWARDEN_CUSTOM_HASH", "SYSWARDEN_CUSTOM_HASH_IPV6":
				return true
			}
			return false
		})
		if err != nil {
			return err
		}
		choice, err := flatThreatListChoice(values)
		if err != nil {
			return historicalNativeSelectorError(err)
		}
		if err := validateHistoricalNativeSources(values["SYSWARDEN_LIST_SELECTOR_VERSION"] == "2", BlocklistsConfig{ListChoice: choice, CustomURL: values["SYSWARDEN_CUSTOM_URL"], CustomURL6: values["SYSWARDEN_CUSTOM_URL_IPV6"], CustomHash: values["SYSWARDEN_CUSTOM_HASH"], CustomHash6: values["SYSWARDEN_CUSTOM_HASH_IPV6"]}); err != nil {
			return err
		}
		if err := source.revalidate(); err != nil {
			return err
		}
		if _, err := os.Lstat(modules); !errors.Is(err, os.ErrNotExist) {
			return errors.New("historical modular configuration appeared or became inaccessible during native update admission")
		}
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("historical modules path is not a real directory")
	}
	snapshot, _, err := captureModuleEdit(modularRoot, userTOMLTarget())
	if err != nil {
		return err
	}
	if err := snapshot.requireEditOwnership(os.Geteuid()); err != nil {
		return err
	}
	var selection threatListSelection
	v := viper.New()
	if err := snapshot.visitSources(modularRoot, func(relative string, raw []byte) error {
		var document map[string]any
		if err := toml.Unmarshal(raw, &document); err != nil {
			return fmt.Errorf("parse %s as TOML: %w", relative, err)
		}
		if _, _, err := canonicalModuleSelection(relative, document, "network.blocklists.list_choice"); err != nil {
			return err
		}
		if err := validateThreatListDocument(relative, document); err != nil {
			return err
		}
		profile, present, err := canonicalModuleSelection(relative, document, "core.install_profile")
		if err != nil {
			return err
		}
		if present {
			switch profile {
			case "", StandardInstallProfile, UnconfiguredInstallProfile:
				v.Set("core.install_profile", profile)
			default:
				return fmt.Errorf("%s has an unsupported core.install_profile for historical update admission", relative)
			}
		}
		selection.record(relative, document, raw)
		return nil
	}); err != nil {
		return err
	}
	if _, exists := os.LookupEnv("SYSWARDEN_CORE_INSTALL_PROFILE"); exists {
		return errors.New("SYSWARDEN_CORE_INSTALL_PROFILE is unsupported for historical native update admission")
	}
	if err := selection.resolve(v); err != nil {
		return historicalNativeSelectorError(err)
	}
	var blocklists BlocklistsConfig
	if err := v.UnmarshalKey("network.blocklists", &blocklists); err != nil {
		return err
	}
	if selection.source == "" && blocklists.ListChoice != ThreatListNone {
		return fmt.Errorf("with no declared choice the running 4.10.4 selects No lists and the candidate standard profile selects Standard. %s", historicalActiveSelectorGuidance)
	}
	if err := validateHistoricalNativeSources(selection.version == ThreatListSelectorVersion, blocklists); err != nil {
		return err
	}
	if err := snapshot.revalidate(modularRoot, false, nil); err != nil {
		return fmt.Errorf("historical threat-list configuration changed during native update admission: %w", err)
	}
	return ctx.Err()
}

// The installed 4.10.4 CLI and scheduled reader ignore the version marker.
// Approval requires the same meaning for both readers while that service runs.
func validateHistoricalNativeSources(currentSelector bool, blocklists BlocklistsConfig) error {
	if currentSelector {
		historical, err := legacyThreatListChoice(blocklists.ListChoice)
		if errors.Is(err, ErrRetiredCriticalList) {
			return fmt.Errorf("version 2 choice 2 selects Custom in the candidate and Critical in the running 4.10.4. %w", historicalNativeSelectorError(err))
		}
		if err != nil {
			return err
		}
		if historical != blocklists.ListChoice {
			return fmt.Errorf("version 2 choice 3 selects No lists in the candidate and Custom in the running 4.10.4. %s", historicalActiveSelectorGuidance)
		}
	}
	if blocklists.CustomSHA256Sidecar != "" || blocklists.CustomSHA256Sidecar6 != "" {
		return errors.New("the running 4.10.4 cannot verify SHA-256 sidecars. Keep explicit pins until the native update is complete")
	}
	if err := validate.Struct(blocklists); err != nil {
		return err
	}
	return validateBlocklistSources(blocklists)
}
