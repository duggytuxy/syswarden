package network

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"syswarden-cli/config"
)

// ThreatIntelSelection binds runtime consumption to the configured authorities,
// independently of whether the hourly updater has run since a TOML change.
type ThreatIntelSelection struct {
	ListChoice              string
	CustomURL               string
	CustomURLIPv6           string
	CustomHash              string
	CustomHashIPv6          string
	CustomSHA256Sidecar     string
	CustomSHA256SidecarIPv6 string
	// OSINTEnabled is decoded for historical configuration compatibility only.
	// It cannot authorize a retired source for managed lists.
	OSINTEnabled bool
	LANMode      bool
}

// ConfiguredThreatIntelSelection refuses a failed load before any feed, kernel
// or schedule mutation can consume the process's fallback configuration.
func ConfiguredThreatIntelSelection() (ThreatIntelSelection, error) {
	if state := config.CurrentLoadState(); state.Degraded {
		return ThreatIntelSelection{}, fmt.Errorf("threat-list configuration is unavailable: %s", state.Error)
	}
	c := config.GlobalConfig
	if c == nil {
		return ThreatIntelSelection{}, fmt.Errorf("threat-list configuration is unavailable")
	}
	selection := ThreatIntelSelection{
		ListChoice: c.ListChoice, CustomURL: c.CustomURL, CustomURLIPv6: c.CustomURLIPv6,
		CustomSHA256Sidecar: c.CustomSHA256Sidecar, CustomSHA256SidecarIPv6: c.CustomSHA256SidecarIPv6,
		CustomHash: c.CustomHash, CustomHashIPv6: c.CustomHashIPv6, LANMode: c.LANMode, OSINTEnabled: c.OSINTEnabled,
	}
	return selection, selection.validate()
}

func (s ThreatIntelSelection) validate() error {
	switch s.ListChoice {
	case config.ThreatListStandard, config.ThreatListNone:
		return nil
	case config.ThreatListCustom:
	default:
		return errors.New("a validated threat-list selection is required")
	}
	if s.CustomURL == "" && s.CustomURLIPv6 == "" {
		return errors.New("custom blocklists require an HTTPS URL and SHA-256 verification")
	}
	for _, family := range []int{4, 6} {
		if err := s.customSource(family).validate(); err != nil {
			return fmt.Errorf("custom IPv%d blocklist: %w", family, err)
		}
	}
	return nil
}

// ReadSelectedThreatIntelFeed validates the bytes and their source identity in
// the same protected feed snapshot before allowing firewall consumption.
func ReadSelectedThreatIntelFeed(path string, selection ThreatIntelSelection) ([]byte, FeedProvenanceStatus, error) {
	if err := selection.validate(); err != nil {
		return nil, FeedProvenanceStatus{}, err
	}
	return readSelectedThreatIntelFeedWith(path, selection, readOfflineQualificationFeed)
}

func readSelectedThreatIntelFeedWith(path string, selection ThreatIntelSelection, read offlineQualificationFeedReader) ([]byte, FeedProvenanceStatus, error) {
	family := 0
	for _, selected := range selectedThreatIntelFeeds(selection.CustomURL, selection.CustomURLIPv6, selection.ListChoice, selection.LANMode, selection.OSINTEnabled) {
		if selected.path == path {
			family = selected.family
			break
		}
	}
	if family == 0 {
		return nil, FeedProvenanceStatus{}, fmt.Errorf("threat feed %s is not selected", filepath.Base(path))
	}
	content, evidence, err := read(path)
	// Standard is optional on a fresh host. Do not treat it as an empty
	// replacement for a previous IPv6 feed when a quorum was unavailable.
	if errors.Is(err, fs.ErrNotExist) && selection.ListChoice == config.ThreatListStandard {
		for _, target := range unselectedThreatIntelTargets("", "", config.ThreatListStandard, false) {
			if _, _, otherErr := read(filepath.Join(target.directory, target.name)); !errors.Is(otherErr, fs.ErrNotExist) {
				return nil, evidence.status, errors.New("Standard requires a verified replacement before retiring an existing threat feed")
			}
		}
	}
	if err != nil {
		return nil, evidence.status, err
	}
	if err := selection.validateEvidence(evidence, family); err != nil {
		return nil, evidence.status, err
	}
	return content, evidence.status, nil
}

// IncludesFamily does not infer an IPv6 authority from the IPv4 standard list.
func (s ThreatIntelSelection) IncludesFamily(family int) bool {
	for _, selected := range selectedThreatIntelFeeds(s.CustomURL, s.CustomURLIPv6, s.ListChoice, s.LANMode, s.OSINTEnabled) {
		if selected.family == family {
			return true
		}
	}
	return false
}
