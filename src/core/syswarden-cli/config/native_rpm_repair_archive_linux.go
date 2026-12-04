//go:build linux

package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
)

type rpmRepairArchiveLookup struct {
	execution, origin, preparation string
}

type rpmRepairLocation struct {
	execution, origin string
	live              bool
}

// FindArchivedRPMRepair returns the preparation that retains the independently
// verified cold-closed execution. Missing evidence in a present archive is an
// integrity error. Only absence of the requested archive returns os.ErrNotExist.
func FindArchivedRPMRepair(ctx context.Context, execution, originExecution string) (string, error) {
	if !nativeDebtHex(execution) || !nativeDebtHex(originExecution) || execution == originExecution {
		return "", errors.New("invalid archived RPM repair selection")
	}
	lookup := rpmRepairArchiveLookup{execution: execution, origin: originExecution}
	if err := verifyOtherNativeDebtCatalog(ctx, "", &lookup); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("archived RPM repair evidence is incomplete: %v", err)
		}
		return "", err
	}
	if lookup.preparation == "" {
		return "", os.ErrNotExist
	}
	return lookup.preparation, nil
}

type rpmRepairRetainedPlan struct {
	Authority      string          `json:"rpm_repair_authority_sha256"`
	Schema         string          `json:"schema"`
	Mode           string          `json:"mode"`
	PackageName    string          `json:"package_name"`
	Format         string          `json:"format"`
	SourceContract string          `json:"source_contract"`
	Source         rpmDebtArtifact `json:"source"`
	Candidate      rpmDebtArtifact `json:"candidate"`
	Original       json.RawMessage `json:"original"`
	Pending        bool            `json:"runtime_activation_pending"`
}

func (p rpmRepairRetainedPlan) matches(e nativeDebtExecution) bool {
	return p.Schema == "syswarden-native-update-preparation/v1" && p.Mode == e.Mode &&
		p.Format == e.Format && p.PackageName == e.PackageName && p.SourceContract == e.SourceContract &&
		string(p.Original) == string(e.Original) && p.Pending && e.RuntimeActivationPending &&
		p.Source.Artifact.SHA256 == e.SourceArtifactSHA256 && p.Candidate.Artifact.SHA256 == e.CandidateArtifactSHA256
}

func rpmRepairChild(parent *os.Root, name string, uid, gid uint32) (*os.Root, os.FileInfo, error) {
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || before.Mode() != os.ModeDir|0700 || st.Uid != uid || st.Gid != gid {
		return nil, nil, errors.New("retained RPM repair directory custody differs")
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, nil, err
	}
	held, err := child.Stat(".")
	if err != nil || !nativeDebtSameStat(before, held) {
		return nil, nil, errors.Join(errors.New("retained RPM repair directory changed"), err, child.Close())
	}
	return child, before, nil
}

func rpmRepairReadExecution(root *os.Root, id string, uid, gid uint32) (plan nativeDebtExecution, err error) {
	raw, err := nativeRepairDebtOriginRecord(root, "execution-plan.json", id, uid, gid)
	if err != nil {
		return plan, err
	}
	err = nativeDebtJSON(raw, &plan)
	if err != nil || !rpmDebtStoppedPlan(plan) || plan.PackageName != "syswarden-base" {
		return plan, errors.Join(errors.New("invalid retained base RPM execution"), err)
	}
	return plan, nil
}

func inspectRPMRepairPreparation(ctx context.Context, catalog, prep *os.Root, digest string, raw []byte, selected string, uid, gid uint32) (_ rpmRepairLocation, result error) {
	var location rpmRepairLocation
	var marker struct {
		Authority string `json:"rpm_repair_authority_sha256"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		return location, err
	}
	names, err := nativeRepairDebtInventory(prep)
	if err != nil {
		return location, err
	}
	if marker.Authority == "" {
		for _, name := range names {
			if strings.HasPrefix(name, "execution-") {
				return location, errors.New("native preparation carries an unauthorized RPM execution archive")
			}
		}
		return location, nil
	}
	var plan rpmRepairRetainedPlan
	if !nativeDebtHex(marker.Authority) || json.Unmarshal(raw, &plan) != nil || plan.Source != plan.Candidate || plan.PackageName != "syswarden-base" {
		return location, errors.New("invalid retained exact RPM repair preparation")
	}
	archived := len(names) == 4 && strings.HasPrefix(names[1], "execution-")
	ordinaryNames := []string{"candidate", "plan.json", "source"}
	parent := catalog
	id := selected
	if archived {
		id = strings.TrimPrefix(names[1], "execution-")
		ordinaryNames = []string{"candidate", "execution-" + id, "plan.json", "source"}
		parent = prep
	}
	if !slices.Equal(names, ordinaryNames) || !nativeDebtHex(id) {
		return location, errors.New("RPM repair preparation lacks its exact live or archived execution")
	}
	name := "execution-" + id
	if archived {
		if _, err := catalog.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return location, errors.New("RPM repair has ambiguous live and archived custody")
		}
	}
	exec, before, err := rpmRepairChild(parent, name, uid, gid)
	if err != nil {
		return location, err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(exec, parent, before)) }()
	e, err := rpmRepairReadExecution(exec, id, uid, gid)
	if err != nil || e.PreparationSHA256 != digest || !plan.matches(e) {
		return location, errors.Join(errors.New("RPM repair execution differs from its retained preparation"), err)
	}
	if err := verifyRPMRepairBundles(ctx, prep, plan, uid, gid); err != nil {
		return location, err
	}
	if !archived {
		if _, err := exec.Lstat("terminal-closed.json"); errors.Is(err, os.ErrNotExist) {
			return rpmRepairLocation{live: true, execution: id}, nil
		} else if err != nil {
			return location, err
		}
	}
	closure, err := nativeDebtRead(exec, "terminal-closed.json", uid, gid)
	if err != nil {
		return location, err
	}
	if err := ValidateRPMRescueReturnClosure(exec, id, closure, uid, gid); err != nil {
		return location, err
	}
	var c rpmDebtReturnClosure
	var o rpmDebtPreparation
	if nativeDebtJSON(closure, &c) != nil || nativeDebtJSON(c.Ordinary, &o) != nil || o.Repair == nil ||
		o.Native.RepairAuthoritySHA256 != plan.Authority || o.Native.Source != plan.Source || o.Native.Candidate != plan.Candidate {
		return location, errors.New("archived RPM repair differs from the original ordinary approval")
	}
	if err := verifyRPMRepairOrigin(ctx, catalog, o.Repair, uid, gid); err != nil {
		return location, err
	}
	return rpmRepairLocation{execution: id, origin: o.Repair.OriginExecution, live: !archived}, nil
}

// Verify the exact original upgrade even when its execution was selected for
// cold-return inspection elsewhere in the catalog scan.
func verifyRPMRepairOrigin(ctx context.Context, catalog *os.Root, a *rpmDebtRepairAuthority, uid, gid uint32) (result error) {
	exec, before, err := rpmRepairChild(catalog, "execution-"+a.OriginExecution, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(exec, catalog, before)) }()
	e, err := rpmRepairReadExecution(exec, a.OriginExecution, uid, gid)
	if err != nil || e.PreparationSHA256 != a.OriginPreparation || e.SourceArtifactSHA256 == e.CandidateArtifactSHA256 {
		return errors.Join(errors.New("RPM repair origin is not the approved base upgrade"), err)
	}
	closure, err := nativeRepairDebtOriginRecord(exec, "terminal-closed.json", a.OriginClosure, uid, gid)
	var c rpmDebtReturnClosure
	var o rpmDebtPreparation
	if err != nil || nativeDebtJSON(closure, &c) != nil || nativeDebtJSON(c.Ordinary, &o) != nil ||
		c.Execution != a.OriginExecution || o.Schema != "syswarden-rpm-rescue-preparation/v4" || o.Native.Candidate != a.Original {
		return errors.Join(errors.New("archived RPM repair lacks its complete original upgrade authority"), err)
	}
	if err := ValidateRPMRescueReturnClosure(exec, a.OriginExecution, closure, uid, gid); err != nil {
		return err
	}
	prep, orig, err := rpmRepairChild(catalog, "preparation-"+a.OriginPreparation, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(prep, catalog, orig)) }()
	raw, err := nativeRepairDebtOriginRecord(prep, "plan.json", a.OriginPreparation, uid, gid)
	var p rpmRepairRetainedPlan
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Authority != "" || !p.matches(e) ||
		p.Source != o.Native.Source || p.Candidate != o.Native.Candidate {
		return errors.Join(errors.New("retained RPM installation preparation differs from the cold origin"), err)
	}
	names, err := nativeRepairDebtInventory(prep)
	if err != nil || !slices.Equal(names, []string{"candidate", "plan.json", "source"}) {
		return errors.Join(errors.New("unrecognized contents in original RPM installation preparation"), err)
	}
	return verifyRPMRepairBundles(ctx, prep, p, uid, gid)
}

func verifyRPMRepairBundles(ctx context.Context, prep *os.Root, p rpmRepairRetainedPlan, uid, gid uint32) error {
	if err := verifyRPMRepairBundle(ctx, prep, "source", p.Source, uid, gid, nativeRepairReleaseRoots); err != nil {
		return err
	}
	return verifyRPMRepairBundle(ctx, prep, "candidate", p.Candidate, uid, gid, nativeRepairReleaseRoots)
}

func verifyRPMRepairBundle(ctx context.Context, prep *os.Root, role string, expected rpmDebtArtifact, uid, gid uint32, roots []byte) (result error) {
	a := expected.Artifact
	if _, ok := nativeRepairDebtVersionNumbers(expected.Version); !ok || a.OS != "linux" || a.Architecture != "amd64" ||
		a.Format != "rpm" || a.PackageName != "syswarden-base" || a.Filename != a.PackageName+"-"+strings.TrimPrefix(expected.Version, "v")+"-1.x86_64.rpm" ||
		a.Size <= 0 || a.Size > 64<<20 || !nativeDebtHex(a.SHA256) || !nativeDebtHex(expected.ManifestSHA256) || !nativeDebtHex(expected.SignatureSHA256) {
		return errors.New("invalid original signed RPM release identity")
	}
	bundle, before, err := rpmRepairChild(prep, role, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(bundle, prep, before)) }()
	names, err := nativeRepairDebtInventory(bundle)
	required := []string{a.Filename, nativeRepairManifestName, nativeRepairManifestName + ".sig"}
	slices.Sort(required)
	if err != nil || !slices.Equal(names, required) {
		return errors.Join(errors.New("unrecognized retained RPM bundle contents"), err)
	}
	manifest, err := nativeRepairDebtOriginRecord(bundle, nativeRepairManifestName, expected.ManifestSHA256, uid, gid)
	var m nativeRepairReleaseManifest
	if err != nil || len(manifest) > 64<<10 || nativeDebtJSON(manifest, &m) != nil || m.Version != expected.Version ||
		m.Schema != "syswarden-update-manifest/v3" || m.NativeTransition != "syswarden-native-dependency-retention/v1" ||
		len(m.Artifacts) != 6 || m.Artifacts[4] != a {
		return errors.Join(errors.New("retained RPM manifest differs from the original release"), err)
	}
	sig, err := nativeRepairDebtOriginRecord(bundle, nativeRepairManifestName+".sig", expected.SignatureSHA256, uid, gid)
	if err != nil {
		return err
	}
	keys, err := DecodeReleaseTrustRoots(roots)
	if err != nil {
		return err
	}
	if err := VerifyNativeReleaseSignature(manifest, sig, keys[m.KeyID]); err != nil {
		return err
	}
	file, err := bundle.OpenFile(a.Filename, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	original, err := file.Stat()
	if err != nil {
		return err
	}
	st, ok := original.Sys().(*syscall.Stat_t)
	if !ok || original.Mode() != 0600 || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || original.Size() != a.Size {
		return errors.New("retained RPM archive metadata differs")
	}
	h := sha256.New()
	n, err := io.Copy(h, nativeRepairContextReader{ctx, io.NewSectionReader(file, 0, a.Size)})
	if err != nil || n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.Join(errors.New("retained RPM archive differs from its signed release"), err)
	}
	named, err := bundle.Lstat(a.Filename)
	if err != nil || !nativeDebtSameStat(original, named) {
		return errors.Join(errors.New("retained RPM archive changed during inspection"), err)
	}
	if _, err := nativeRepairDebtOriginRecord(bundle, nativeRepairManifestName, expected.ManifestSHA256, uid, gid); err != nil {
		return err
	}
	if _, err := nativeRepairDebtOriginRecord(bundle, nativeRepairManifestName+".sig", expected.SignatureSHA256, uid, gid); err != nil {
		return err
	}
	return ctx.Err()
}
