//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
)

const systemdPolicyUnit = "wg-quick@wg-syswarden.service"
const systemdPolicyProperties = "Id,Names,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,NeedDaemonReload,MainPID,ControlPID,Job,InvocationID,ActiveEnterTimestampMonotonic,ActiveExitTimestampMonotonic,InactiveEnterTimestampMonotonic,InactiveExitTimestampMonotonic,WantedBy,RequiredBy,UpheldBy,BoundBy,TriggeredBy,OnSuccessOf,OnFailureOf"

// SystemdWireGuardPolicyHost is a read-only observation. Publishing a mask is
// separate from manager acknowledgement and never proves live start exclusion.
type SystemdWireGuardPolicyHost struct {
	Schema                string `json:"schema"`
	SHA256                string `json:"sha256"`
	MaskAcknowledged      bool   `json:"mask_acknowledged"`
	ManagerReloadRequired bool   `json:"manager_reload_required"`
}

type systemdPolicyHost struct {
	files   nativeOpenRCObserver
	query   func(context.Context, ...string) ([]byte, error)
	attest  func() error
	lineage bool
}
type systemdPolicyObservation struct {
	view       SystemdWireGuardPolicyHost
	inputs     map[string]nativeOpenRCProof
	properties map[string]string
	lookup     []string
}

func productionSystemdPolicyHost() systemdPolicyHost {
	return systemdPolicyHost{
		files: nativeOpenRCObserver{root: "/", uid: 0, gid: 0},
		query: func(ctx context.Context, args ...string) ([]byte, error) {
			return nativeUpdateReadCommand(ctx, "/usr/bin/systemctl", args...)
		},
		attest: func() error {
			fence, err := wireguardstate.InspectSystemdPolicyFence("/", 0, 0)
			if err != nil {
				return err
			}
			if fence.Published || fence.Retained != nil {
				return attestOfflineSystemdWireGuardDefinition(productionFirewallRemovalPreparationHost())
			}
			return AttestWireGuardServiceDefinition()
		},
	}
}
func systemdPolicyEnvironment() error {
	if os.Geteuid() != 0 || IsAlpine() {
		return errors.New("systemd WireGuard migration requires root and systemd")
	}
	state, err := classifyServiceManagerRuntime(false)
	if err != nil || state != serviceManagerActive {
		return errors.Join(errors.New("systemd WireGuard migration requires the active native manager"), err)
	}
	return nil
}
func parseSystemdPolicyProperties(raw []byte, fence wireguardstate.SystemdPolicyFenceSnapshot) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > 64<<10 || raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\x00\r") {
		return nil, errors.New("invalid systemd policy properties")
	}
	allowed := map[string]bool{}
	for _, key := range strings.Split(systemdPolicyProperties, ",") {
		allowed[key] = true
	}
	result := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !allowed[key] {
			return nil, errors.New("unknown systemd policy property")
		}
		if _, found := result[key]; found {
			return nil, errors.New("duplicate systemd policy property")
		}
		result[key] = value
	}
	if len(result) != len(allowed) {
		return nil, errors.New("incomplete systemd policy properties")
	}
	// systemctl renders the native (0, object-path) no-job tuple as an empty
	// property value, not the decimal text "0". The key must still be present.
	if result["Id"] != systemdPolicyUnit || result["Names"] != systemdPolicyUnit || result["DropInPaths"] != "" || result["ActiveState"] != "inactive" || result["SubState"] != "dead" || result["MainPID"] != "0" || result["ControlPID"] != "0" || result["Job"] != "" {
		return nil, errors.New("WireGuard manager has an alias, override, active process or pending job")
	}
	// Disabled installation state does not exclude activation by another unit.
	// Require empty reverse activation relationships in every native view; the
	// protected disk inventory independently covers unloaded unit definitions.
	for _, key := range []string{"WantedBy", "RequiredBy", "UpheldBy", "BoundBy", "TriggeredBy", "OnSuccessOf", "OnFailureOf"} {
		if result[key] != "" {
			return nil, errors.New("WireGuard has a reverse activation dependency requiring administrator review")
		}
	}
	if result["NeedDaemonReload"] != "no" && result["NeedDaemonReload"] != "yes" {
		return nil, errors.New("unknown WireGuard manager reload state")
	}
	for _, key := range []string{"ActiveEnterTimestampMonotonic", "ActiveExitTimestampMonotonic", "InactiveEnterTimestampMonotonic", "InactiveExitTimestampMonotonic"} {
		n, err := strconv.ParseUint(result[key], 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != result[key] {
			return nil, errors.New("invalid WireGuard manager activity timestamp")
		}
	}
	if id := result["InvocationID"]; id != "" && (len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "") {
		return nil, errors.New("invalid WireGuard invocation identity")
	}
	switch result["LoadState"] {
	case "loaded":
		if result["FragmentPath"] != "/usr/lib/systemd/system/wg-quick@.service" && result["FragmentPath"] != "/lib/systemd/system/wg-quick@.service" {
			return nil, errors.New("WireGuard manager uses an unreviewed fragment")
		}
		// A newly published on-disk mask can coexist with the previously loaded
		// inactive template until daemon-reload. That view is not acknowledged.
		if result["UnitFileState"] != "disabled" && !(fence.Published && result["UnitFileState"] == "masked") {
			return nil, errors.New("WireGuard service is not disabled")
		}
	case "masked":
		if (!fence.Published && fence.Retained == nil) || result["FragmentPath"] != wireguardstate.SystemdPolicyFencePath || (result["UnitFileState"] != "masked" && !(fence.Retained != nil && result["UnitFileState"] == "disabled")) {
			return nil, errors.New("WireGuard mask lacks exact product fence custody")
		}
	default:
		return nil, errors.New("unsupported WireGuard manager load state")
	}
	return result, nil
}

var systemdPolicyLookupPaths = map[string]bool{
	"/etc/systemd/system.control": true, "/run/systemd/system.control": true,
	"/run/systemd/transient": true, "/run/systemd/generator.early": true,
	"/etc/systemd/system": true, "/etc/systemd/system.attached": true,
	"/run/systemd/system": true, "/run/systemd/system.attached": true,
	"/run/systemd/generator": true, "/usr/local/lib/systemd/system": true,
	"/usr/lib/systemd/system": true, "/run/systemd/generator.late": true,
}

func parseSystemdPolicyLookupPaths(raw []byte) ([]string, error) {
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\x00\r\t") {
		return nil, errors.New("invalid native unit lookup paths")
	}
	paths := strings.Split(strings.TrimSuffix(string(raw), "\n"), " ")
	seen := map[string]bool{}
	for _, name := range paths {
		if !systemdPolicyLookupPaths[name] || seen[name] {
			return nil, errors.New("unreviewed native unit lookup path")
		}
		seen[name] = true
	}
	if !seen["/etc/systemd/system"] || !seen["/usr/lib/systemd/system"] {
		return nil, errors.New("missing native unit lookup roots")
	}
	return paths, nil
}
func systemdPolicyOwnedFenceName(name string) bool {
	for _, p := range []string{wireguardstate.SystemdPolicyFencePath, wireguardstate.SystemdPolicyFenceIntentPath, wireguardstate.SystemdPolicyFenceStagePath, wireguardstate.SystemdPolicyFencePreparedPath, wireguardstate.SystemdPolicyFenceReceiptPath, wireguardstate.SystemdPolicyFenceArchivePath} {
		if name == path.Base(p) {
			return true
		}
	}
	return false
}
func captureSystemdPolicyInputs(host systemdPolicyHost, paths []string, fence wireguardstate.SystemdPolicyFenceSnapshot) (proofs map[string]nativeOpenRCProof, result error) {
	root, err := os.OpenRoot(host.files.root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	r := &nativeOpenRCRead{host: host.files, root: root, proofs: map[string]nativeOpenRCProof{}}
	for _, absolute := range paths {
		name := strings.TrimPrefix(absolute, "/")
		entries, err := r.entries(name)
		if errors.Is(err, os.ErrNotExist) {
			r.proofs[name+"/"] = nativeOpenRCProof{}
			continue
		}
		if err != nil {
			return nil, err
		}
		var members []string
		for _, entry := range entries {
			part := entry.Name()
			if absolute == "/etc/systemd/system" && systemdPolicyIgnoredMember(host, part) {
				continue
			}
			members = append(members, part)
			// Unit-type, dash-prefix, template and instance drop-ins all affect this
			// unit. Unknown overrides are preserved and refused, never executed.
			if part == "service.d" || part == "wg-.service.d" || part == "wg-quick@.service.d" || part == systemdPolicyUnit+".d" || part == systemdPolicyUnit {
				return nil, errors.New("WireGuard unit has a shared or instance override requiring review")
			}
			if part == "wg-quick@.service" {
				if absolute != "/usr/lib/systemd/system" {
					return nil, errors.New("WireGuard template is shadowed")
				}
				if _, err := r.file(name+"/"+part, 1<<20); err != nil {
					return nil, err
				}
			}
			if strings.HasSuffix(part, ".wants") || strings.HasSuffix(part, ".requires") || strings.HasSuffix(part, ".upholds") {
				nested, err := r.entries(name + "/" + part)
				if err != nil {
					return nil, err
				}
				for _, link := range nested {
					if link.Name() == systemdPolicyUnit {
						return nil, errors.New("WireGuard instance has an enabled dependency")
					}
				}
			}
		}
		sort.Strings(members)
		record := r.proofs[name+"/"]
		record.content = strings.Join(members, "\n")
		r.proofs[name+"/"] = record
	}
	if _, err := r.file("usr/lib/systemd/system/wg-quick@.service", 1<<20); err != nil {
		return nil, err
	}
	if _, err := r.file("usr/bin/wg-quick", 1<<20); err != nil {
		return nil, err
	}
	if _, err := r.file("usr/bin/systemctl", 3<<20); err != nil {
		return nil, err
	}
	dependencies, err := captureSystemdPolicyDependencies(host, paths)
	if err != nil {
		return nil, err
	}
	for key, proof := range dependencies {
		if _, duplicate := r.proofs[key]; duplicate {
			return nil, errors.New("duplicate systemd dependency custody key")
		}
		r.proofs[key] = proof
	}
	current, err := inspectSystemdPolicyFenceForHost(host)
	if err != nil || !reflect.DeepEqual(current, fence) {
		return nil, errors.Join(errors.New("systemd policy fence changed while reading manager inputs"), err)
	}
	return r.proofs, nil
}
func observeSystemdPolicyHost(ctx context.Context, host systemdPolicyHost) (observation systemdPolicyObservation, err error) {
	if ctx == nil || host.query == nil || host.attest == nil {
		return observation, errors.New("systemd policy observation dependencies are absent")
	}
	if err = ctx.Err(); err != nil {
		return
	}
	fence, err := inspectSystemdPolicyFenceForHost(host)
	if err != nil {
		return observation, err
	}
	raw, err := host.query(ctx, "--no-pager", "show", "--all", "--property="+systemdPolicyProperties, systemdPolicyUnit)
	if err != nil {
		return observation, err
	}
	properties, err := parseSystemdPolicyProperties(raw, fence)
	if err != nil {
		return observation, err
	}
	lookup, err := host.query(ctx, "--no-pager", "show", "--property=UnitPath", "--value")
	if err != nil {
		return observation, err
	}
	paths, err := parseSystemdPolicyLookupPaths(lookup)
	if err != nil {
		return observation, err
	}
	inputs, err := captureSystemdPolicyInputs(host, paths, fence)
	if err != nil {
		return observation, err
	}
	inputDigest, err := openRCPolicyProofDigest(inputs)
	if err != nil {
		return observation, err
	}
	encoded, err := json.Marshal(struct {
		Inputs     string
		Properties map[string]string
		Lookup     []string
	}{inputDigest, properties, paths})
	if err != nil {
		return observation, err
	}
	acknowledged := fence.Published && properties["LoadState"] == "masked" && properties["NeedDaemonReload"] == "no"
	return systemdPolicyObservation{view: SystemdWireGuardPolicyHost{Schema: "syswarden-systemd-wg-policy-host-v1", SHA256: apkTransitionDigest(encoded), MaskAcknowledged: acknowledged, ManagerReloadRequired: properties["NeedDaemonReload"] == "yes" || fence.Published && !acknowledged || fence.Retained != nil && properties["LoadState"] == "masked"}, inputs: inputs, properties: properties, lookup: paths}, ctx.Err()
}
func inspectSystemdPolicyHost(ctx context.Context, host systemdPolicyHost) (systemdPolicyObservation, error) {
	if host.attest == nil {
		return systemdPolicyObservation{}, errors.New("systemd policy package attestation is absent")
	}
	if err := host.attest(); err != nil {
		return systemdPolicyObservation{}, err
	}
	first, err := observeSystemdPolicyHost(ctx, host)
	if err != nil {
		return first, err
	}
	second, err := observeSystemdPolicyHost(ctx, host)
	if err != nil || first.view != second.view || !sameNativeOpenRCProofs(first.inputs, second.inputs) {
		return systemdPolicyObservation{}, errors.Join(errors.New("systemd policy host changed during review"), err)
	}
	return second, nil
}
func InspectSystemdWireGuardPolicyHost(ctx context.Context) (SystemdWireGuardPolicyHost, error) {
	if err := systemdPolicyEnvironment(); err != nil {
		return SystemdWireGuardPolicyHost{}, err
	}
	observation, err := inspectSystemdPolicyHost(ctx, productionSystemdPolicyHost())
	return observation.view, err
}
