//go:build linux

package system

import (
	"errors"
	"strings"
)

type nativeRPMDNF4Row struct {
	Action   string `json:"action"`
	Identity string `json:"identity"`
}

type nativeRPMDNF4Selection struct {
	SourceArchive    string             `json:"source_archive"`
	CandidateArchive string             `json:"candidate_archive"`
	Reason           string             `json:"reason"`
	Rows             []nativeRPMDNF4Row `json:"rows"`
	RPMRows          []nativeRPMDNF4Row `json:"rpm_rows"`
}

// The caller has already checked both signed package headers and the full
// installed inventory. Compare the solver's two roles with those independent reads.
func validateNativeRPMDNF4Selection(preflight bool, reply nativeRPMQueryReply) error {
	selection := reply.Selection
	if !preflight {
		if selection != nil {
			return errors.New("unexpected DNF4 selection outside the base preflight")
		}
		return nil
	}
	if selection == nil || len(selection.Rows) != 2 || len(selection.RPMRows) != 2 || len(reply.Packages) != 2 {
		return errors.New("DNF4 preflight requires exactly one upgrade and one upgraded source")
	}
	source, target := reply.Packages[0], reply.Packages[1]
	if source.Input.Artifact.SHA256 != selection.SourceArchive || target.Input.Artifact.SHA256 != selection.CandidateArchive {
		return errors.New("DNF4 selection differs from the signed RPM archives")
	}
	sourceID, err := nativeRPMQueryNEVRA(source.Header)
	if err != nil {
		return err
	}
	targetID, err := nativeRPMQueryNEVRA(target.Header)
	if err != nil {
		return err
	}
	incoming, outgoing := "upgrade", "upgraded"
	if selection.SourceArchive == selection.CandidateArchive {
		if source.Input.Version != target.Input.Version || source.Input.Artifact != target.Input.Artifact || source.Input.ManifestSHA256 != target.Input.ManifestSHA256 || source.Input.SignatureSHA256 != target.Input.SignatureSHA256 || source.Input.Artifact.PackageName != baseNativePackageName || sourceID != targetID {
			return errors.New("DNF4 reinstall differs from its single signed origin")
		}
		incoming, outgoing = "reinstall", "reinstalled"
	} else if sourceID == targetID {
		return errors.New("DNF4 refuses substitution at the installed RPM version")
	}
	if selection.Rows[0] != (nativeRPMDNF4Row{incoming, targetID}) || selection.Rows[1] != (nativeRPMDNF4Row{outgoing, sourceID}) {
		return errors.New("DNF4 actions differ from the authenticated RPM headers")
	}
	if selection.RPMRows[0] != (nativeRPMDNF4Row{"add", targetID}) || selection.RPMRows[1] != (nativeRPMDNF4Row{"remove", sourceID}) {
		return errors.New("librpm actions differ from the authenticated RPM headers")
	}
	if selection.Reason != "user" && selection.Reason != "dependency" {
		return errors.New("DNF4 preflight requires a user or dependency installation reason")
	}
	name := source.Input.Artifact.PackageName
	if !validNativeProductPackageName(name) || target.Input.Artifact.PackageName != name || !strings.HasPrefix(sourceID, name+"\t") || !strings.HasPrefix(targetID, name+"\t") {
		return errors.New("DNF4 selection requires the same authenticated product identity")
	}
	count := 0
	for row := range strings.SplitSeq(reply.Rows, "\n") {
		if strings.HasPrefix(row, name+"\t") {
			if row != sourceID+"\t"+selection.Reason {
				return errors.New("DNF4 selection differs from the installed product package or reason")
			}
			count++
		}
	}
	if count != 1 {
		return errors.New("DNF4 selection requires one installed product package")
	}
	return nil
}

type nativeRPMStoppedPlugin struct {
	Name           string `json:"name"`
	Implementation string `json:"implementation"`
	Origin         string `json:"origin"`
}
type rpmRescueVendorHeader struct {
	Package      string            `json:"package"`
	HeaderSHA256 string            `json:"header_sha256"`
	Files        map[string]string `json:"files"`
}

const rpmRescueAlmaCertificate = "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10"

type nativeRPMStoppedPluginReview struct {
	BackupUnclaimed bool                     `json:"backup_parent_unclaimed"`
	VendorHeaders   []rpmRescueVendorHeader  `json:"vendor_headers"`
	Plugins         []nativeRPMStoppedPlugin `json:"plugins"`
	Inputs          []nativeRPMQueryImage    `json:"inputs"`
}

func validateNativeRPMStoppedPlugins(stopped bool, review *nativeRPMStoppedPluginReview, original []nativeRPMQueryImage) error {
	if !stopped && review == nil {
		return nil
	}
	if !stopped || review == nil || review.Plugins == nil || len(review.Plugins) > 128 || len(review.Inputs) < len(original) || len(review.Inputs) > 1024 {
		return errors.New("unexpected or incomplete stopped DNF4 plugin registry")
	}
	if err := validateNativeRPMQueryInputs(review.Inputs); err != nil {
		return err
	}
	available := make(map[string]nativeRPMQueryImage, len(review.Inputs))
	for _, file := range review.Inputs {
		available[file.Path] = file
	}
	originalPaths := make(map[string]bool, len(original))
	for _, input := range original {
		originalPaths[input.Path] = true
		if available[input.Path] != input {
			return errors.New("stopped DNF4 plugin loading changed an original runtime input")
		}
	}
	names := map[string]bool{}
	for _, p := range review.Plugins {
		if p.Name == "" || len(p.Name) > 128 || strings.ContainsAny(p.Name, "/\x00\r\n\t ") || names[p.Name] {
			return errors.New("stopped DNF4 plugin name is invalid or duplicated")
		}
		names[p.Name] = true
		if !originalPaths[p.Origin] {
			return errors.New("stopped DNF4 plugin origin was absent from passive discovery")
		}
		for _, source := range []string{p.Implementation, p.Origin} {
			if !strings.HasPrefix(source, "/usr/") || !strings.HasSuffix(source, ".py") || !validSHA256(available[source].SHA256) {
				return errors.New("stopped DNF4 plugin source lacks a retained implementation")
			}
		}
	}
	return checkRPMRescueVendorHeaders(review.VendorHeaders, available)
}

// Bind the signature results from confined librpm to the executable bytes and
// certificate that Go independently reopened from the stopped root.
func checkRPMRescueVendorHeaders(headers []rpmRescueVendorHeader, available map[string]nativeRPMQueryImage) error {
	expected := map[string][]string{
		"bash":               {"/usr/bin/bash"},
		"glibc":              {"/usr/sbin/ldconfig"},
		"glibc-common":       {},
		"rpm-plugin-selinux": {"/usr/lib64/rpm-plugins/selinux.so"},
		"systemd":            {"/usr/bin/systemctl", "/usr/lib/systemd/systemd-update-helper"},
	}
	cert := available[rpmRescueAlmaCertificate]
	if len(headers) != len(expected) || cert.SHA256 != "de57c3c0a2dcde88ff5b894e74335f55a0ec074815f36d472270d937c16f077b" {
		return errors.New("stopped RPM trigger evidence lacks its qualified distribution certificate or package headers")
	}
	for i, header := range headers {
		paths, found := expected[header.Package]
		if !found || (i > 0 && headers[i-1].Package >= header.Package) || !validSHA256(header.HeaderSHA256) || header.Files == nil || len(header.Files) != len(paths) {
			return errors.New("stopped RPM trigger header proof is incomplete")
		}
		for _, path := range paths {
			image := available[path]
			if !validSHA256(image.SHA256) || header.Files[path] != image.SHA256 || image.Identity.Device != cert.Identity.Device || image.Identity.Mode&0111 == 0 || image.Identity.Mode&07022 != 0 {
				return errors.New("stopped RPM trigger executable differs from its verified runtime file")
			}
		}
	}
	return nil
}
