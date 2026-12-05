//go:build linux

package system

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"unicode/utf8"
)

// This is a conservative dependency admission scanner, not a systemd parser.
// It retains all protected unit/drop-in bytes, including shadowed definitions.
// Unknown quoting, escaping or possible instance expansion requires review.
const systemdPolicyDependencyFileLimit = 128 << 10
const systemdPolicyDependencyLineLimit = 32 << 10

var systemdPolicyActivatorKeys = map[string]bool{
	"Wants": true, "Requires": true, "Requisite": true, "BindsTo": true,
	"BindTo": true, "RequiresOverridable": true, "RequisiteOverridable": true,
	"Upholds": true, "OnSuccess": true, "OnFailure": true,
	"Unit": true, "Service": true, "Sockets": true,
}

func systemdPolicyUnitFile(name string) bool {
	for _, suffix := range []string{".service", ".target", ".socket", ".timer", ".path", ".mount", ".automount", ".swap", ".slice", ".scope"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func systemdPolicyDependencyTargets() []string {
	return []string{systemdPolicyUnit, "wg-quick@wg-syswarden", "wg-quick@.service", "wg-quick@wg-syswarden.socket", "wg-quick@wg-syswarden.timer", "wg-quick@wg-syswarden.path", "wg-quick@.socket", "wg-quick@.timer", "wg-quick@.path"}
}

// A fixed prefix and suffix can exclude an unrelated specifier expansion.
// Otherwise refuse rather than guess its instance, machine or manager context.
func systemdPolicyDependencyMayTarget(token string) bool {
	for _, target := range systemdPolicyDependencyTargets() {
		if token == target {
			return true
		}
	}
	first := strings.IndexByte(token, '%')
	if first < 0 {
		return false
	}
	last := strings.LastIndexByte(token, '%')
	if last+1 >= len(token) {
		return true
	}
	prefix, suffix := token[:first], token[last+2:]
	for _, target := range systemdPolicyDependencyTargets() {
		if strings.HasPrefix(target, prefix) && strings.HasSuffix(target, suffix) {
			return true
		}
	}
	return false
}

func inspectSystemdPolicyDependencyContent(name string, raw []byte) error {
	if len(raw) > systemdPolicyDependencyFileLimit || !utf8.Valid(raw) || strings.ContainsAny(string(raw), "\x00\r\ufeff") {
		return errors.New("unsupported systemd dependency content")
	}
	pending := ""
	inspect := func(line string) error {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, ".include") {
			return errors.New("systemd dependency includes require explicit review")
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !systemdPolicyActivatorKeys[strings.TrimSpace(key)] {
			return nil
		}
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, "\\\"'") {
			return errors.New("quoted or escaped systemd activators require explicit review")
		}
		for _, token := range strings.Fields(value) {
			if systemdPolicyDependencyMayTarget(token) {
				return fmt.Errorf("systemd dependency in %s can activate the owned WireGuard instance", name)
			}
		}
		return nil
	}
	for _, rawLine := range strings.Split(string(raw), "\n") {
		if len(rawLine) > systemdPolicyDependencyLineLimit {
			return errors.New("systemd dependency line exceeds its bound")
		}
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		continued := strings.HasSuffix(line, "\\")
		if continued {
			line = strings.TrimSuffix(line, "\\")
		}
		pending += line
		if len(pending) > systemdPolicyDependencyLineLimit {
			return errors.New("systemd logical dependency exceeds its bound")
		}
		if continued {
			pending += " "
			continue
		}
		if err := inspect(pending); err != nil {
			return err
		}
		pending = ""
	}
	if pending != "" {
		return errors.New("unterminated systemd dependency continuation")
	}
	return nil
}

type systemdPolicyDependencyRead struct {
	reader  *nativeOpenRCRead
	roots   map[string]bool
	members map[string]string
	visited map[string]bool
	entries int
	assets  int
	lineage bool
}

func (d *systemdPolicyDependencyRead) list(name string, excludeFence bool) ([]os.DirEntry, error) {
	entries, err := d.reader.entries(name)
	if err != nil {
		return nil, err
	}
	d.entries += len(entries)
	if d.entries > nativeOpenRCInventoryLimit {
		return nil, errors.New("systemd dependency inventory exceeds its entry bound")
	}
	var names []string
	for _, entry := range entries {
		if excludeFence && systemdPolicyIgnoredMember(systemdPolicyHost{lineage: d.lineage}, entry.Name()) {
			continue
		}
		names = append(names, entry.Name())
	}
	d.members[name+"/"] = strings.Join(names, "\n")
	return entries, nil
}

func (d *systemdPolicyDependencyRead) allowed(name string) bool {
	for root := range d.roots {
		if strings.HasPrefix(name, root+"/") {
			return true
		}
	}
	return false
}

func (d *systemdPolicyDependencyRead) asset(name string, chain map[string]bool) error {
	if chain[name] || len(chain) >= 8 {
		return errors.New("cyclic or excessive systemd dependency alias")
	}
	if d.visited[name] {
		return nil
	}
	d.assets++
	if d.assets > nativeOpenRCInventoryLimit || len(d.reader.proofs) > nativeOpenRCInventoryLimit {
		return errors.New("systemd dependency proof inventory exceeds its bound")
	}
	chain[name] = true
	defer delete(chain, name)
	info, parent, err := d.reader.entry(name)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, readErr := parent.Readlink(path.Base(name))
		closeErr := parent.Close()
		if readErr != nil || closeErr != nil {
			return errors.Join(readErr, closeErr)
		}
		if present, err := d.reader.link(name, target); err != nil || !present {
			return errors.Join(errors.New("systemd dependency alias disappeared"), err)
		}
		if target == "/dev/null" {
			d.visited[name] = true
			return nil
		}
		if path.Clean(target) != target {
			return errors.New("noncanonical systemd dependency link requires explicit review")
		}
		resolved := path.Clean(path.Join(path.Dir(name), target))
		if strings.HasPrefix(target, "/") {
			resolved = strings.TrimPrefix(path.Clean(target), "/")
		}
		// The only extra alias admitted is the protected merged-/usr vendor root.
		// Its original link bytes and identity become retained inputs too.
		if strings.HasPrefix(resolved, "lib/systemd/system/") && d.roots["usr/lib/systemd/system"] {
			if present, err := d.reader.link("lib", "usr/lib", "/usr/lib"); err != nil || !present {
				return errors.Join(errors.New("systemd merged vendor alias disappeared"), err)
			}
			resolved = "usr/" + resolved
		}
		if systemdPolicyDependencyMayTarget(path.Base(resolved)) || path.Base(resolved) == "wg-quick@.service" {
			return errors.New("systemd alias can activate the owned WireGuard instance")
		}
		if !d.allowed(resolved) {
			if err := d.linkedDefinition(name, resolved); err != nil {
				return err
			}
			d.visited[name] = true
			return nil
		}
		// Native dependency links may name a unit in the lookup inventory even
		// when their literal target is absent. Admit only an exact plain name
		// and retain every alternative definition, alias and missing path.
		if d.plainDependencyLink(name, resolved) && d.reader.absent(resolved) == nil {
			if err := d.lookupDependency(name, chain); err != nil {
				return err
			}
		} else if err := d.asset(resolved, chain); err != nil {
			return err
		}
	} else {
		if err := parent.Close(); err != nil {
			return err
		}
		content, err := d.reader.file(name, systemdPolicyDependencyFileLimit)
		if err != nil {
			return err
		}
		if err := inspectSystemdPolicyDependencyContent(name, content); err != nil {
			return err
		}
	}
	d.visited[name] = true
	return nil
}

// Systemd follows a top-level linked unit outside its lookup paths as a
// definition, not an alias. Observe only protected configuration locations and
// one regular leaf. Never follow another external alias or inspect pseudo-files.
// These inputs remain administrator/vendor property; this grants no ownership.
func (d *systemdPolicyDependencyRead) linkedDefinition(name, resolved string) error {
	if !d.roots[path.Dir(name)] {
		return errors.New("external systemd dependency target requires explicit review")
	}
	allowed := false
	for _, prefix := range []string{"etc/", "usr/lib/", "usr/local/lib/", "opt/"} {
		if strings.HasPrefix(resolved, prefix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return errors.New("systemd linked definition is outside protected configuration locations")
	}
	content, err := d.reader.file(resolved, systemdPolicyDependencyFileLimit)
	if err != nil {
		return err
	}
	return inspectSystemdPolicyDependencyContent(name, content)
}

// Dependency directories are interpreted by unit name by systemd. This is
// deliberately narrower than its full instance/template expansion semantics.
func (d *systemdPolicyDependencyRead) plainDependencyLink(name, resolved string) bool {
	base, parent := path.Base(name), path.Dir(name)
	if base != path.Base(resolved) || !d.roots[path.Dir(parent)] || !d.roots[path.Dir(resolved)] || len(base) > 255 || strings.HasPrefix(base, ".") {
		return false
	}
	if !strings.HasSuffix(parent, ".wants") && !strings.HasSuffix(parent, ".requires") && !strings.HasSuffix(parent, ".upholds") {
		return false
	}
	if !systemdPolicyUnitFile(base) {
		return false
	}
	for _, c := range base {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(":-_.", c) {
			continue
		}
		return false
	}
	return true
}

func (d *systemdPolicyDependencyRead) lookupDependency(name string, chain map[string]bool) error {
	found := false
	for root := range d.roots {
		candidate := root + "/" + path.Base(name)
		_, parent, err := d.reader.entry(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := parent.Close(); err != nil {
			return err
		}
		if err := d.asset(candidate, chain); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return errors.New("systemd dependency has no protected unit definition")
	}
	return nil
}

// captureSystemdPolicyDependencies must be merged into every policy observation,
// including the guard immediately before mask retirement and final completion.
// Prefixing its proof keys prevents later ordinary reader calls from replacing
// retained directory membership with an ancestor-only directory observation.
func captureSystemdPolicyDependencies(host systemdPolicyHost, paths []string) (proofs map[string]nativeOpenRCProof, result error) {
	root, err := os.OpenRoot(host.files.root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: host.files, root: root, proofs: map[string]nativeOpenRCProof{}}
	d := systemdPolicyDependencyRead{reader: reader, roots: map[string]bool{}, members: map[string]string{}, visited: map[string]bool{}, lineage: host.lineage}
	for _, absolute := range paths {
		if !systemdPolicyLookupPaths[absolute] || d.roots[strings.TrimPrefix(absolute, "/")] {
			return nil, errors.New("invalid dependency lookup roots")
		}
		d.roots[strings.TrimPrefix(absolute, "/")] = true
	}
	if len(d.roots) == 0 || len(d.roots) > len(systemdPolicyLookupPaths) {
		return nil, errors.New("missing or excessive dependency lookup roots")
	}
	for _, absolute := range paths {
		name := strings.TrimPrefix(absolute, "/")
		entries, err := d.list(name, absolute == "/etc/systemd/system")
		if errors.Is(err, os.ErrNotExist) {
			reader.proofs[name+"/"] = nativeOpenRCProof{}
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			part := entry.Name()
			if absolute == "/etc/systemd/system" && systemdPolicyIgnoredMember(host, part) {
				continue
			}
			relative := name + "/" + part
			if systemdPolicyUnitFile(part) {
				if part != "wg-quick@.service" && systemdPolicyDependencyMayTarget(part) {
					return nil, errors.New("systemd unit can implicitly activate the owned WireGuard instance")
				}
				if err := d.asset(relative, map[string]bool{}); err != nil {
					return nil, err
				}
			} else if strings.HasSuffix(part, ".d") || strings.HasSuffix(part, ".wants") || strings.HasSuffix(part, ".requires") || strings.HasSuffix(part, ".upholds") {
				nested, err := d.list(relative, false)
				if err != nil {
					return nil, err
				}
				for _, child := range nested {
					childName := child.Name()
					if strings.HasSuffix(part, ".d") && !strings.HasSuffix(childName, ".conf") {
						continue
					}
					if !strings.HasSuffix(part, ".d") && !systemdPolicyUnitFile(childName) {
						return nil, errors.New("unsupported systemd dependency entry")
					}
					if systemdPolicyDependencyMayTarget(childName) {
						return nil, errors.New("enabled dependency can activate the owned WireGuard instance")
					}
					if err := d.asset(relative+"/"+childName, map[string]bool{}); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if len(reader.proofs) > nativeOpenRCInventoryLimit {
		return nil, errors.New("systemd dependency proof inventory exceeds its bound")
	}
	for name, members := range d.members {
		proof := reader.proofs[name]
		proof.content = members
		reader.proofs[name] = proof
	}
	proofs = make(map[string]nativeOpenRCProof, len(reader.proofs))
	for name, proof := range reader.proofs {
		proofs["systemd-dependency:"+name] = proof
	}
	return proofs, nil
}
