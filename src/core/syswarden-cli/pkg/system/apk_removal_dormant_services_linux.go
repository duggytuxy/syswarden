//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

const apkRemovalDormantServicesSchema = "syswarden-apk-removal-dormant-services/v1"

// The absent pair is a distinct prospective scope, never an interpretation of
// an earlier default-runlevel witness or proof of never-activated history.
const apkRemovalAbsentServicesSchema = "syswarden-apk-removal-absent-services/v1"
const apkRemovalDormantServicesLeaf = "original-dormant-services.json"
const apkRemovalDormantServicesLimit = 2 << 20

func apkRemovalKeeperReleaseSchema(schema string) bool {
	return schema == apkRemovalKeeperReleaseJournalSchema || schema == apkRemovalKeeperDormantJournalSchema
}

// This prospective witness records dormant OpenRC filesystem inputs. Neither
// filesystem observations nor their protected retention prove process absence,
// complete dependency custody, live-rule preservation or permission to enable a
// service. The caller must hold independent manager and consumer exclusion.
// Old journals cannot acquire this witness after loss of original custody.
type apkRemovalDormantServices struct {
	Schema                  string                   `json:"schema"`
	PlanSHA256              string                   `json:"plan_sha256"`
	HostSHA256              string                   `json:"host_sha256"`
	PayloadSHA256           string                   `json:"payload_sha256"`
	ArtifactSHA256          string                   `json:"artifact_sha256"`
	RecoveryAuthorized      bool                     `json:"recovery_authorized"`
	RuntimeServicesIncluded bool                     `json:"runtime_services_included"`
	RuntimeRulesIncluded    bool                     `json:"runtime_rules_included"`
	RunlevelLinks           []string                 `json:"runlevel_links"`
	Inputs                  []apkRemovalDormantInput `json:"inputs"`
}

type apkRemovalDormantInput struct {
	Path             string                `json:"path"`
	Kind             string                `json:"kind"`
	Identity         apkTransitionIdentity `json:"identity"`
	ContentSHA256    string                `json:"content_sha256"`
	AttributesSHA256 string                `json:"attributes_sha256,omitempty"`
}

func apkRemovalDormantBinding(record apkRemovalKeeperJournalRecord) (apkRemovalDormantServices, error) {
	var empty apkRemovalDormantServices
	if record.Schema != apkRemovalKeeperReleaseJournalSchema && record.Schema != apkRemovalKeeperDormantJournalSchema || record.OriginalRelease == nil || !validSHA256(record.OriginalHostSHA256) || !validSHA256(record.OriginalPayloadSHA256) {
		return empty, errors.New("APK dormant service capture requires authenticated original scope")
	}
	digest, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		return empty, err
	}
	return apkRemovalDormantServices{Schema: apkRemovalDormantServicesSchema, PlanSHA256: digest, HostSHA256: record.OriginalHostSHA256, PayloadSHA256: record.OriginalPayloadSHA256, ArtifactSHA256: record.OriginalRelease.Artifact.SHA256, RunlevelLinks: []string{}}, nil
}

func captureAPKRemovalDormantServices(ctx context.Context, host string, record apkRemovalKeeperJournalRecord, original *apkRemovalHostEvidence, guard func(context.Context) error) (*apkRemovalDormantServices, error) {
	if ctx == nil || guard == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return nil, errors.New("APK dormant service capture requires independent manager and consumer custody")
	}
	if err := validateAPKRemovalHostEvidence(original); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(original)
	if err != nil || original.Schema != apkRemovalHostAttributesSchema || apkTransitionDigest(raw) != record.OriginalHostSHA256 {
		return nil, errors.Join(errors.New("APK dormant service capture differs from original host evidence"), err)
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		boot, err := observeAPKRemovalKeeperBoot()
		if err != nil || boot != record.Plan.Original.BootID {
			return errors.Join(errors.New("APK dormant service capture requires the original boot"), err)
		}
		return guard(ctx)
	}
	if err := check(); err != nil {
		return nil, err
	}
	first, err := captureAPKRemovalDormantServicesOnce(ctx, host, record, original)
	if err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	second, err := captureAPKRemovalDormantServicesOnce(ctx, host, record, original)
	if err != nil || !reflect.DeepEqual(first, second) {
		return nil, errors.Join(errors.New("APK dormant service inputs changed during capture"), err)
	}
	current, err := captureAPKRemovalHostAttributes(ctx, host)
	if err != nil || !reflect.DeepEqual(original, current) {
		return nil, errors.Join(errors.New("APK dormant service capture lost original host custody"), err)
	}
	if err := check(); err != nil {
		return nil, err
	}
	return second, nil
}

func captureAPKRemovalDormantServicesOnce(ctx context.Context, host string, record apkRemovalKeeperJournalRecord, original *apkRemovalHostEvidence) (_ *apkRemovalDormantServices, result error) {
	witness, err := apkRemovalDormantBinding(record)
	if err != nil {
		return nil, err
	}
	observer, err := apkRemovalOpenRCObserver(host)
	if err != nil {
		return nil, err
	}
	services, proofs, err := captureNativeOpenRCServices(observer, nil)
	if err != nil {
		return nil, err
	}
	absentPair := true
	for _, service := range services {
		absentPair = absentPair && service.load == "not-found" && service.active == "inactive" && service.enabled == "disabled" && service.runlevels == ""
	}
	if absentPair {
		witness.Schema = apkRemovalAbsentServicesSchema
	} else {
		for _, service := range services {
			if service.load != "loaded" || service.active != "inactive" || service.enabled != "enabled" || service.runlevels != "default" {
				return nil, errors.New("APK service witness requires an absent pair or the known inactive default-runlevel pair")
			}
			witness.RunlevelLinks = append(witness.RunlevelLinks, "etc/runlevels/default/"+service.name)
		}
	}
	sort.Strings(witness.RunlevelLinks)
	root, err := os.OpenRoot(host)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	r := &nativeOpenRCRead{host: observer, root: root, proofs: proofs}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		if err := r.absent(name); err != nil {
			return nil, err
		}
	}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, kind := range []string{"daemons", "options"} {
			if err := r.absent("run/openrc/" + kind + "/" + service); err != nil {
				return nil, err
			}
		}
	}
	if err := apkRemovalDormantNamespaces(r); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(r.proofs))
	for name := range r.proofs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := r.proofs[name]
		// Alias inspection records an unrelated regular endpoint's identity
		// without reading its content. Bind those bytes too, using the same
		// bounded protected reader used by later recovery observations.
		if p.identity != nil && p.identity.Mode().IsRegular() {
			before := p.identity
			if _, err := r.file(name, 1<<20); err != nil {
				return nil, err
			}
			p = r.proofs[name]
			if !sameWireGuardDefinitionIdentity(before, p.identity) {
				return nil, errors.New("APK dormant service endpoint changed while binding bytes")
			}
		}
		entry := apkRemovalDormantInput{Path: name, Kind: "absent", ContentSHA256: apkTransitionDigest([]byte(p.content))}
		if p.identity != nil {
			entry.Identity = apkRemovalHostIdentity(p.identity)
			entry.Kind = "file"
			if p.identity.IsDir() {
				entry.Kind = "directory"
			} else if p.identity.Mode()&os.ModeSymlink != 0 {
				entry.Kind = "symlink"
			}
			relative := strings.TrimSuffix(name, "/")
			if name == "/" {
				relative = "."
			}
			entry.AttributesSHA256, err = nativeUpdateDataAttributes(root, relative)
			if err != nil {
				return nil, err
			}
		} else if strings.HasSuffix(name, "/membership") {
			entry.Kind = "membership"
		}
		witness.Inputs = append(witness.Inputs, entry)
	}
	if err := validateAPKRemovalDormantServices(&witness, record, original); err != nil {
		return nil, err
	}
	return &witness, nil
}

// Complete namespace membership is retained, including unrelated entries. Only
// the exact default-runlevel pair may refer to the product service definitions.
func apkRemovalDormantNamespaces(r *nativeOpenRCRead) error {
	directories := []string{"etc/init.d", "etc/conf.d", "etc/runlevels", "usr/local/etc/init.d", "etc/rc.conf.d", "usr/lib/rc/plugins", "usr/libexec/rc/plugins", "run/openrc"}
	levels, err := r.entries("etc/runlevels")
	if err != nil {
		return err
	}
	for _, level := range levels {
		directories = append(directories, "etc/runlevels/"+level.Name())
	}
	for _, state := range []string{"started", "stopped", "starting", "stopping", "inactive", "wasinactive", "failed", "crashed", "hotplugged", "exclusive", "daemons", "options", "scheduled"} {
		directories = append(directories, "run/openrc/"+state)
	}
	scheduled, err := r.entries("run/openrc/scheduled")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, dependency := range scheduled {
		if !dependency.IsDir() {
			return errors.New("APK dormant service scheduling is ambiguous")
		}
		directories = append(directories, "run/openrc/scheduled/"+dependency.Name())
	}
	services := []string{"syswarden-core", "syswarden-firewall"}
	for _, directory := range directories {
		entries, err := r.entries(directory)
		if errors.Is(err, fs.ErrNotExist) {
			if err := r.absent(directory); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		var members []string
		for _, entry := range entries {
			members = append(members, entry.Name())
			known := false
			for _, service := range services {
				if strings.HasPrefix(entry.Name(), service+".") {
					return errors.New("APK dormant service variants require separate recovery")
				}
				if entry.Name() == service {
					known = directory == "etc/init.d" || directory == "etc/runlevels/default"
					if !known {
						return errors.New("APK dormant service has additional manager state")
					}
				}
			}
			if !known && entry.Type()&os.ModeSymlink != 0 {
				if err := activationOpenRCCompatibilityAlias(r, path.Join(directory, entry.Name()), services); err != nil {
					return err
				}
			}
		}
		r.proofs[directory+"/membership"] = nativeOpenRCProof{content: strings.Join(members, "\n")}
	}
	return nil
}

func validateAPKRemovalDormantServices(e *apkRemovalDormantServices, record apkRemovalKeeperJournalRecord, original *apkRemovalHostEvidence) error {
	want, err := apkRemovalDormantBinding(record)
	if err != nil {
		return err
	}
	if e == nil || (e.Schema != want.Schema && e.Schema != apkRemovalAbsentServicesSchema) || e.PlanSHA256 != want.PlanSHA256 || e.HostSHA256 != want.HostSHA256 || e.PayloadSHA256 != want.PayloadSHA256 || e.ArtifactSHA256 != want.ArtifactSHA256 || e.RecoveryAuthorized || e.RuntimeServicesIncluded || e.RuntimeRulesIncluded || len(e.Inputs) == 0 || len(e.Inputs) > nativeOpenRCInventoryLimit {
		return errors.New("APK dormant service witness has incompatible scope or authority")
	}
	if err := validateAPKRemovalHostEvidence(original); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(original)
	if err != nil || original.Schema != apkRemovalHostAttributesSchema || apkTransitionDigest(raw) != e.HostSHA256 {
		return errors.New("APK dormant service witness lost its exact host binding")
	}
	entries := make(map[string]apkRemovalHostEntry, len(original.Entries))
	for _, entry := range original.Entries {
		entries[entry.Path] = entry
	}
	expected := []string{"etc/runlevels/default/syswarden-core", "etc/runlevels/default/syswarden-firewall"}
	if e.Schema == apkRemovalAbsentServicesSchema {
		if e.RunlevelLinks == nil || len(e.RunlevelLinks) != 0 {
			return errors.New("APK absent service witness cannot retain runlevel links")
		}
	} else if !reflect.DeepEqual(e.RunlevelLinks, expected) {
		return errors.New("APK dormant service witness has unsupported runlevel scope")
	}
	inputs := map[string]apkRemovalDormantInput{}
	previous := ""
	for _, entry := range e.Inputs {
		if entry.Path <= previous || len(entry.Path) > 4096 || strings.ContainsAny(entry.Path, "\x00\r\n") || entry.Path != "/" && (path.IsAbs(entry.Path) || path.Clean(strings.TrimSuffix(entry.Path, "/")) != strings.TrimSuffix(entry.Path, "/")) || !validSHA256(entry.ContentSHA256) {
			return errors.New("APK dormant service input is noncanonical")
		}
		previous = entry.Path
		if entry.Kind == "absent" || entry.Kind == "membership" {
			if entry.Identity != (apkTransitionIdentity{}) || entry.AttributesSHA256 != "" || entry.Kind == "absent" && entry.ContentSHA256 != apkTransitionDigest(nil) || entry.Kind == "membership" && !strings.HasSuffix(entry.Path, "/membership") {
				return errors.New("APK dormant service input kind differs from its evidence")
			}
		} else if entry.Kind != "file" && entry.Kind != "symlink" && entry.Kind != "directory" || entry.Identity.Inode == 0 || entry.Identity.Device == 0 || !validSHA256(entry.AttributesSHA256) {
			return errors.New("APK dormant service input identity is incomplete")
		}
		inputs[entry.Path] = entry
	}
	for _, link := range expected {
		service := path.Base(link)
		definition := "etc/init.d/" + service
		if e.Schema == apkRemovalAbsentServicesSchema {
			for _, name := range []string{link, definition} {
				parent, found := entries[path.Dir(name)]
				if inputs[name].Kind != "absent" || !found || parent.Kind != "directory" || !parent.Inventoried {
					return errors.New("APK absent service input lacks exact retained parent membership")
				}
				if _, found := entries[name]; found {
					return errors.New("APK absent service input contradicts retained host state")
				}
				for _, child := range parent.Children {
					if child == path.Base(name) {
						return errors.New("APK absent service input contradicts retained parent membership")
					}
				}
			}
		} else {
			l, d := entries[link], entries[definition]
			if l.Kind != "symlink" || l.Target != "../../init.d/"+service && l.Target != "/etc/init.d/"+service || d.Kind != "file" {
				return errors.New("APK dormant service link lacks its exact retained definition")
			}
			for _, entry := range []apkRemovalHostEntry{l, d} {
				content := entry.Content
				if entry.Kind == "symlink" {
					content = []byte(entry.Target)
				}
				if inputs[entry.Path] != (apkRemovalDormantInput{entry.Path, entry.Kind, entry.Identity, apkTransitionDigest(content), entry.AttributesSHA256}) {
					return errors.New("APK dormant service input differs from retained host identity or bytes")
				}
			}
		}
		for _, kind := range []string{"started", "stopped", "starting", "stopping", "inactive", "wasinactive", "failed", "crashed", "hotplugged", "exclusive", "daemons", "options"} {
			if inputs["run/openrc/"+kind+"/"+service].Kind != "absent" {
				return errors.New("APK dormant service witness lacks explicit manager-state absence")
			}
		}
	}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock", "run/openrc/rc.starting", "run/openrc/rc.stopping", "run/openrc/openrc-run.sh"} {
		if inputs[name].Kind != "absent" {
			return errors.New("APK dormant service witness lacks an explicit pending-state check")
		}
	}
	if inputs["etc/rc.conf"].Kind != "file" || inputs["run/openrc/softlevel"].Kind != "file" || inputs["etc/runlevels/default/membership"].Kind != "membership" {
		return errors.New("APK dormant service witness lacks global manager inputs")
	}
	return nil
}

func (j *apkRemovalKeeperJournal) readDormantServices() (*apkRemovalDormantServices, error) {
	leaf, ok := j.leaves[apkRemovalDormantServicesLeaf]
	if j.record.Schema != apkRemovalKeeperDormantJournalSchema || !ok || leaf.sha256 != j.record.OriginalDormantServicesSHA256 {
		return nil, errors.New("APK original journal has no prospective dormant service custody")
	}
	raw, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	if err != nil {
		return nil, err
	}
	var evidence apkRemovalDormantServices
	if err := decodeAPKTransitionJSON(raw, &evidence); err != nil {
		return nil, err
	}
	original, err := j.readHostEvidence()
	if err != nil {
		return nil, err
	}
	if err := validateAPKRemovalDormantServices(&evidence, j.record, original); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(&evidence)
	if err != nil || !bytes.Equal(raw, canonical) || apkTransitionDigest(raw) != j.record.OriginalDormantServicesSHA256 {
		return nil, errors.New("APK dormant service evidence encoding or binding differs")
	}
	return &evidence, nil
}

func (j *apkRemovalKeeperJournal) publishDormantServices(ctx context.Context, evidence *apkRemovalDormantServices, original *apkRemovalHostEvidence) error {
	if err := validateAPKRemovalDormantServices(evidence, j.record, original); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(evidence)
	if err != nil || len(raw) > apkRemovalDormantServicesLimit || apkTransitionDigest(raw) != j.record.OriginalDormantServicesSHA256 {
		return errors.Join(errors.New("APK dormant service evidence binding differs"), err)
	}
	if err := j.publish(ctx, apkRemovalDormantServicesLeaf, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return err
	}
	return j.capture(apkRemovalDormantServicesLeaf, j.record.OriginalDormantServicesSHA256, apkRemovalDormantServicesLimit)
}

func (j *apkRemovalKeeperJournal) revalidateDormantServicesSource(ctx context.Context, host string, guard func(context.Context) error) error {
	if err := j.Revalidate(ctx); err != nil {
		return err
	}
	original, err := j.readHostEvidence()
	if err != nil {
		return err
	}
	want, err := j.readDormantServices()
	if err != nil {
		return err
	}
	current, err := captureAPKRemovalDormantServices(ctx, host, j.record, original, guard)
	if err != nil || !reflect.DeepEqual(want, current) {
		return errors.Join(errors.New("APK prospective dormant service source changed"), err)
	}
	return j.Revalidate(ctx)
}
