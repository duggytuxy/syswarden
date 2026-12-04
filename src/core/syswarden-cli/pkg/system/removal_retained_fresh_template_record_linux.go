//go:build linux

package system

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The separate decision preserves one generated template and carries the
// accompanying operator selections. A V1 reader sees only the operator files
// in its own directory.
func encodeRetainedFreshTemplatePlan(plan OperatorConfigurationRetentionPlan) ([]byte, error) {
	origin := plan.RetainedFreshTemplate
	if plan.Schema != freshTemplateRetentionSchema || plan.Authority != operatorRetentionAuthority ||
		origin == nil || origin.File.Path != retainedMigrationUserPath || !origin.File.CreationProvenance || len(plan.Files) > 127 ||
		!validSHA256(origin.UserFingerprint) || !validSHA256(origin.MasterFingerprint) {
		return nil, fmt.Errorf("invalid preserved fresh template decision")
	}

	// Inserting the template into a copy preserves the original review order.
	// The V1 encoder checks the combined inventory's paths, order, metadata,
	// volume and content digests, including duplicate paths on either side.
	at, _ := slices.BinarySearchFunc(plan.Files, origin.File.Path, func(file LegacyLogRetentionFile, path string) int {
		return strings.Compare(file.Path, path)
	})
	templateMetadata := origin.File
	// V1 represents operator files only. Check the original metadata against
	// its common bounds without granting the copied entry V1 authority.
	templateMetadata.CreationProvenance = false
	files := slices.Insert(slices.Clone(plan.Files), at, templateMetadata)
	for _, file := range files {
		if file.Type != "" {
			return nil, fmt.Errorf("unexpected file type in preserved fresh template decision")
		}
	}
	_, err := encodeOperatorConfigurationRetention(OperatorConfigurationRetentionPlan{
		Schema: operatorRetentionSchema, Authority: operatorRetentionAuthority, Files: files,
	})
	if err != nil {
		return nil, err
	}
	if len(plan.Files) == 0 {
		plan.Files = []LegacyLogRetentionFile{}
	}
	wire, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	if len(wire) > 64<<10 {
		return nil, fmt.Errorf("preserved fresh template decision exceeds its byte bound")
	}
	return wire, nil
}

func decodeRetainedFreshTemplatePlan(wire []byte) (OperatorConfigurationRetentionPlan, error) {
	var plan OperatorConfigurationRetentionPlan
	if len(wire) == 0 || len(wire) > 64<<10 {
		return plan, fmt.Errorf("preserved fresh template decision is empty or oversized")
	}
	if err := json.Unmarshal(wire, &plan); err != nil {
		return OperatorConfigurationRetentionPlan{}, err
	}
	canonical, err := encodeRetainedFreshTemplatePlan(plan)
	if err != nil {
		return OperatorConfigurationRetentionPlan{}, err
	}
	if !bytes.Equal(canonical, wire) {
		return OperatorConfigurationRetentionPlan{}, fmt.Errorf("preserved fresh template decision is not canonical")
	}
	return plan, nil
}

// records names the existing V1 decision directory. Only its fixed private
// sibling may hold a combined decision for the reviewed digest.
func persistedFreshTemplatePlan(records, digest string) (OperatorConfigurationRetentionPlan, error) {
	var empty OperatorConfigurationRetentionPlan
	if !validSHA256(digest) || records != filepath.Clean(records) || filepath.Base(records) != "operator-configuration" {
		return empty, fmt.Errorf("invalid preserved fresh template decision location or digest")
	}
	directory := filepath.Join(filepath.Dir(records), freshTemplateRetentionDirectory)
	wire, err := readRetentionDecisionWire(directory, digest+".retention")
	if err != nil {
		return empty, err
	}
	plan, err := decodeRetainedFreshTemplatePlan(wire)
	if err != nil {
		return empty, err
	}
	for _, file := range append(slices.Clone(plan.Files), plan.RetainedFreshTemplate.File) {
		if int64(file.Identity.UID) != int64(os.Geteuid()) || int64(file.Identity.GID) != int64(os.Getegid()) {
			return empty, fmt.Errorf("preserved fresh template decision has an unexpected original owner")
		}
	}
	if len(plan.Files) != 0 {
		projection := administratorProjection(plan)
		adminDigest, err := OperatorConfigurationRetentionPlanSHA256(projection)
		if err != nil {
			return empty, err
		}
		if _, err := readOperatorRetentionDecision(records, adminDigest+".retention"); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return empty, fmt.Errorf("recorded fresh template decision lacks its original operator retention projection")
			}
			return empty, err
		}
	}
	return plan, nil
}
