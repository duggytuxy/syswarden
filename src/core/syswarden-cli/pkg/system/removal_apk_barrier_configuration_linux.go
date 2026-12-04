//go:build linux

package system

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
)

func apkBarrierOperatorDecisions() (OperatorConfigurationRetentionPlan, string, []string, error) {
	var empty OperatorConfigurationRetentionPlan
	previous := make(map[string][]string)
	records, err := readOperatorConfigurationDecisionsWith(operatorRetentionRecordsPath, func(name string, plan OperatorConfigurationRetentionPlan) {
		digest := strings.TrimSuffix(name, ".retention")
		if template := plan.RetainedFreshTemplate; template != nil {
			previous[retainedMigrationUserPath] = append(previous[retainedMigrationUserPath], digest)
			return
		}
		for _, f := range plan.Files {
			previous[f.Path] = append(previous[f.Path], digest)
		}
	})
	if err != nil {
		return empty, "", nil, err
	}
	current, err := inspectOperatorConfigurationRetentionInventory("/etc/syswarden/config", true, records.userOverrides...)
	if err != nil {
		return empty, "", nil, err
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(current)
	if err != nil {
		return empty, "", nil, err
	}
	var decisions []string
	if template := current.RetainedFreshTemplate; template != nil {
		if !records.keepsFreshTemplate(*template) {
			return empty, "", nil, errors.New("APK residual fresh user template requires its exact preservation decision")
		}
		decisions = append(decisions, previous[retainedMigrationUserPath]...)
	}
	for _, file := range current.Files {
		receipts := previous[file.Path]
		if len(receipts) == 0 {
			return empty, "", nil, errors.New("APK residual configuration requires an explicit preservation decision for every current file")
		}
		decisions = append(decisions, receipts...)
	}
	slices.Sort(decisions)
	return current, digest, slices.Compact(decisions), nil
}

type apkBarrierLayout struct {
	path    string
	entries []string
}

func apkBarrierResidualLayout(saved []apkTransitionHostEntry, approved OperatorConfigurationRetentionPlan) ([]apkBarrierLayout, error) {
	// The closed host snapshot recursively inventoried etc/syswarden. Presence
	// is required only for directories recorded there or needed by approved files.
	optional := map[string]bool{"etc/syswarden/config/modules": false, "etc/syswarden/lists": false, "etc/syswarden/tls": false}
	for _, e := range saved {
		if _, known := optional[e.Path]; known && !e.Absent {
			optional[e.Path] = true
		}
	}
	root := apkBarrierLayout{"etc/syswarden", []string{"config"}}
	cfg := apkBarrierLayout{path: "etc/syswarden/config"}
	modules := apkBarrierLayout{path: "etc/syswarden/config/modules"}
	for _, f := range approved.Files {
		switch {
		case f.Path == "/etc/syswarden/config/config.toml":
			cfg.entries = append(cfg.entries, "config.toml")
		case filepath.Dir(f.Path) == "/etc/syswarden/config/modules" && operatorRetentionPath(f.Path):
			if !optional[modules.path] {
				return nil, errors.New("APK approved module lacks its closed original directory")
			}
			modules.entries = append(modules.entries, filepath.Base(f.Path))
		default:
			return nil, errors.New("APK approved file escaped the supported configuration layout")
		}
	}
	if approved.RetainedFreshTemplate != nil {
		if !optional[modules.path] {
			return nil, errors.New("APK retained fresh user template lacks its closed original directory")
		}
		modules.entries = append(modules.entries, filepath.Base(retainedMigrationUserPath))
	}
	if optional[modules.path] {
		cfg.entries = append(cfg.entries, "modules")
	}
	layout := []apkBarrierLayout{root, cfg}
	if optional[modules.path] {
		layout = append(layout, modules)
	}
	for _, name := range []string{"lists", "tls"} {
		path := "etc/syswarden/" + name
		if optional[path] {
			layout[0].entries = append(layout[0].entries, name)
			layout = append(layout, apkBarrierLayout{path: path})
		}
	}
	return layout, nil
}
