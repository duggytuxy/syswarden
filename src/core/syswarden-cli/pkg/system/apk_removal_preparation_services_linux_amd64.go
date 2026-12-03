//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path"
	"reflect"
	"sort"
	"strings"
	"syscall"
)

// Services is a read-only comparison image, never a service-manager owner.
// The first preparation scope admits only the exact absent service pair.
// Existing loaded, active or ambiguous definitions require separate support.
type apkRemovalPreparationServices struct {
	EngineSHA256 string                   `json:"engine_sha256"`
	Inputs       []apkRemovalDormantInput `json:"inputs"`
}

func validateAPKRemovalPreparationServices(s apkRemovalPreparationServices) error {
	if !validSHA256(s.EngineSHA256) || len(s.Inputs) == 0 || len(s.Inputs) > nativeOpenRCInventoryLimit {
		return errors.New("APK preparation requires exact bounded service observations")
	}
	required := map[string]bool{}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, prefix := range []string{"etc/init.d/", "etc/conf.d/", "run/openrc/exclusive/", "run/openrc/daemons/", "run/openrc/options/"} {
			required[prefix+service] = false
		}
	}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		required[name] = false
	}
	previous := ""
	membership := false
	for _, input := range s.Inputs {
		name := input.Path
		canonical := name
		if input.Kind == "directory" && name != "/" {
			// The original OpenRC observer binds directory keys with one trailing
			// slash. Preserve those bytes instead of normalizing saved evidence.
			if !strings.HasSuffix(name, "/") {
				return errors.New("APK preparation directory lacks its original proof key")
			}
			canonical = strings.TrimSuffix(name, "/")
		}
		if name == "" || strings.ContainsRune(name, 0) || name == "/" && input.Kind != "directory" || name != "/" && (path.IsAbs(canonical) || path.Clean(canonical) != canonical || canonical == "" || canonical == "." || canonical == ".." || strings.HasPrefix(canonical, "../")) || previous != "" && name <= previous {
			return errors.New("APK preparation service inventory is not canonical and unique")
		}
		previous = name
		if !validSHA256(input.ContentSHA256) {
			return errors.New("APK preparation service input lacks exact bytes")
		}
		switch input.Kind {
		case "absent", "membership":
			if input.Identity != (apkTransitionIdentity{}) || input.AttributesSHA256 != "" || input.Kind == "absent" && input.ContentSHA256 != apkTransitionDigest(nil) {
				return errors.New("APK preparation service absence or membership mixes physical identity")
			}
		case "file", "directory", "symlink":
			expectedType := map[string]uint32{"file": syscall.S_IFREG, "directory": syscall.S_IFDIR, "symlink": syscall.S_IFLNK}[input.Kind]
			if input.Identity.Mode&syscall.S_IFMT != expectedType {
				return errors.New("APK preparation service input kind differs from its physical mode")
			}
			if input.Identity.Inode == 0 || input.Identity.Device == 0 || input.Identity.UID != 0 || input.Identity.GID != 0 || !validSHA256(input.AttributesSHA256) {
				return errors.New("APK preparation service input lacks protected original metadata")
			}
		default:
			return errors.New("APK preparation service inventory kind is unsupported")
		}
		if _, ok := required[name]; ok {
			if input.Kind != "absent" {
				return errors.New("APK preparation requires the exact absent service pair and manager names")
			}
			required[name] = true
		}
		if name == openRCWireGuardMutexDirectory+"/membership" {
			membership = input.Kind == "membership"
		}
	}
	if !membership {
		return errors.New("APK preparation lacks original manager namespace membership")
	}
	for _, present := range required {
		if !present {
			return errors.New("APK preparation service absence inventory is incomplete")
		}
	}
	return nil
}

func captureAPKRemovalPreparationServices(ctx context.Context) (*apkRemovalPreparationServices, error) {
	return captureAPKRemovalPreparationServicesAvoidingImages(ctx, [3]apkTransitionIdentity{})
}

func captureAPKRemovalPreparationServicesAvoidingImages(ctx context.Context, avoid [3]apkTransitionIdentity) (*apkRemovalPreparationServices, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return nil, errors.New("APK preparation service assessment requires root and a live context")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK preparation service assessment requires a finite deadline")
	}
	first, err := captureAPKRemovalPreparationServicesOnceAvoidingImages(ctx, avoid)
	if err != nil {
		return nil, err
	}
	second, err := captureAPKRemovalPreparationServicesOnceAvoidingImages(ctx, avoid)
	if err != nil || !reflect.DeepEqual(first, second) {
		return nil, errors.Join(errors.New("APK preparation service inputs changed during assessment"), err)
	}
	return first, ctx.Err()
}

func captureAPKRemovalPreparationServicesOnceAvoidingImages(ctx context.Context, avoid [3]apkTransitionIdentity) (_ *apkRemovalPreparationServices, result error) {
	observer := nativeOpenRCObserver{"/", 0, 0}
	services, proofs, err := captureNativeOpenRCServicesAvoidingImages(observer, nil, avoid)
	if err != nil {
		return nil, err
	}
	if len(services) != 2 {
		return nil, errors.New("APK preparation requires both original service observations")
	}
	names := map[string]bool{"syswarden-core": false, "syswarden-firewall": false}
	for _, service := range services {
		seen, ok := names[service.name]
		if !ok || seen || service.load != "not-found" || service.active != "inactive" || service.enabled != "disabled" || service.runlevels != "" {
			return nil, errors.New("APK preparation supports only the exact absent service pair")
		}
		names[service.name] = true
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	r := &nativeOpenRCRead{host: observer, root: root, proofs: proofs, avoidImageReads: avoid}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		if err := r.absent(name); err != nil {
			return nil, err
		}
	}
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, prefix := range []string{"etc/init.d/", "etc/conf.d/", "run/openrc/exclusive/", "run/openrc/daemons/", "run/openrc/options/"} {
			if err := r.absent(prefix + service); err != nil {
				return nil, err
			}
		}
	}
	if err := apkRemovalDormantNamespaces(r); err != nil {
		return nil, err
	}
	out := &apkRemovalPreparationServices{Inputs: []apkRemovalDormantInput{}}
	engineReader := &nativeOpenRCRead{host: observer, root: root, proofs: map[string]nativeOpenRCProof{}, avoidImageReads: avoid}
	out.EngineSHA256, err = observeAPKRemovalManagerEngine(engineReader)
	if err != nil {
		return nil, err
	}
	ordered := make([]string, 0, len(r.proofs))
	for name := range r.proofs {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		proof := r.proofs[name]
		if proof.identity != nil && proof.identity.Mode().IsRegular() {
			before := proof.identity
			if _, err := r.file(name, 1<<20); err != nil {
				return nil, err
			}
			proof = r.proofs[name]
			if !sameWireGuardDefinitionIdentity(before, proof.identity) {
				return nil, errors.New("APK preparation service endpoint changed while binding bytes")
			}
		}
		input := apkRemovalDormantInput{Path: name, Kind: "absent", ContentSHA256: apkTransitionDigest([]byte(proof.content))}
		if proof.identity != nil {
			input.Identity = apkRemovalHostIdentity(proof.identity)
			input.Kind = "file"
			if proof.identity.IsDir() {
				input.Kind = "directory"
			} else if proof.identity.Mode()&os.ModeSymlink != 0 {
				input.Kind = "symlink"
			}
			relative := strings.TrimSuffix(name, "/")
			if name == "/" {
				relative = "."
			}
			input.AttributesSHA256, err = nativeUpdateDataAttributes(root, relative)
			if err != nil {
				return nil, err
			}
		} else if strings.HasSuffix(name, "/membership") {
			input.Kind = "membership"
		}
		out.Inputs = append(out.Inputs, input)
	}
	if err := validateAPKRemovalPreparationServices(*out); err != nil {
		return nil, err
	}
	return out, nil
}

// The current kernel/name protocol does not provide exact shared OpenRC-name
// restoration in the presence of replaced names or existing waiters. Refuse
// before consuming approval, creating a journal, attaching an effect owner or
// creating either manager name. A scope digest cannot replace that prerequisite.
func preflightAPKRemovalPreparationManagerRestoration(ctx context.Context, c *apkRemovalConsumerCustody, scope apkRemovalPreparationScope) error {
	if c == nil || ctx == nil {
		return errors.New("APK preparation requires original live consumer custody")
	}
	if err := c.Revalidate(ctx); err != nil {
		return err
	}
	if err := validateAPKRemovalPreparationServices(scope.Services); err != nil {
		return err
	}
	current, err := captureAPKRemovalPreparationServices(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(*current, scope.Services) {
		return errors.New("APK preparation service scope changed before approval")
	}
	return errAPKPreparationManagerRestoration
}
