//go:build linux

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
)

const nativeRepairDebtSourceV2 = "syswarden-native-repair-source/v2"

// ErrNativeRepairOriginActiveDispatcher identifies the shared gate left by a transaction.
var ErrNativeRepairOriginActiveDispatcher = errors.New("native repair public update origin still has an active dispatcher")

const nativeRepairPublicDEBSHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"

// These script records come from the same reviewed published DEB as the
// archive digest. The inventory writer sorts scripts by name.
func nativeRepairPublicDEBScripts() []nativeRepairDebtScript {
	return []nativeRepairDebtScript{
		{"postinst", 91749, "0cc5f313a9c90aa53a79877bf5a13e5cabd5c962c6780e60d3399152e5434579"},
		{"postrm", 101567, "5bcba64141a9166f1858cd402b6559f1695a9466bea7f65a4f68ae686bd3f9ae"},
		{"preinst", 103870, "463435701de5eeb7a12e552b32bc5b57b7d9ea324a2c2a51201ecb53eb84f5ff"},
		{"prerm", 76470, "bb6f2bd67724c75febf64a28ff18689a864c45fee401a1305adee4947112a000"},
	}
}

// Debian origin preparations have no RPM fields. Canonical decoding rejects
// other preparation shapes even when they name the same candidate.
type nativeRepairDebtPublicPreparation struct {
	Schema                   string                   `json:"schema"`
	Mode                     string                   `json:"mode"`
	PackageName              string                   `json:"package_name"`
	Format                   string                   `json:"format"`
	SourceContract           string                   `json:"source_contract"`
	Source                   nativeRepairDebtArtifact `json:"source"`
	Candidate                nativeRepairDebtArtifact `json:"candidate"`
	Original                 json.RawMessage          `json:"original"`
	RuntimeActivationPending bool                     `json:"runtime_activation_pending"`
}

func nativeRepairDebtOriginRecord(root *os.Root, name, digest string, uid, gid uint32) ([]byte, error) {
	raw, err := nativeDebtRead(root, name, uid, gid)
	if err != nil || nativeDebtDigest(raw) != digest {
		return nil, errors.Join(errors.New("native repair public update origin record is missing or changed"), err)
	}
	return raw, nil
}

func closeNativeRepairDebtOriginDirectory(root, parent *os.Root, before os.FileInfo) error {
	held, heldErr := root.Stat(".")
	var named os.FileInfo
	var namedErr error
	if parent == nil {
		named, namedErr = os.Lstat(root.Name())
	} else {
		named, namedErr = parent.Lstat(filepath.Base(root.Name()))
	}
	closeErr := root.Close()
	if heldErr != nil || namedErr != nil || !nativeDebtSameStat(before, held) || !nativeDebtSameStat(before, named) {
		return errors.Join(errors.New("native repair public update origin directory changed"), heldErr, namedErr, closeErr)
	}
	return closeErr
}

// VerifyCooperativeRepairOrigin replays the independent startup reader before
// publishing any three-script repair from a cooperative source.
func VerifyCooperativeRepairOrigin(ctx context.Context, record []byte) error {
	if ctx == nil {
		return errors.New("cooperative repair requires an active context")
	}
	var source nativeRepairDebtSource
	if err := nativeDebtJSON(record, &source); err != nil {
		return err
	}
	if source.DEBRemovalPolicy == "" || source.Schema != "syswarden-native-repair-source/v1" || !nativeDebtHex(source.Origin.UpdateExecutionSHA256) || !nativeDebtHex(source.Origin.UpdatePreparationSHA256) || !nativeDebtHex(source.Origin.TerminalClosureSHA256) {
		return errors.New("cooperative repair origin is incomplete")
	}
	return verifyNativeRepairDebtOrigin(ctx, nativeUpdateDebtRoot, source, 0, 0, "")
}

// Both harmless reviews and effect-bearing executions reach this check through
// their exact repair preparation. An old repair retains its original v1 rules.
func verifyNativeRepairDebtOrigin(ctx context.Context, path string, source nativeRepairDebtSource, uid, gid uint32, partialGate string) (result error) {
	return verifyNativeRepairDebtOriginWithRoots(ctx, path, source, uid, gid, nativeRepairReleaseRoots, partialGate)
}

func verifyNativeRepairDebtOriginWithRoots(ctx context.Context, path string, source nativeRepairDebtSource, uid, gid uint32, roots []byte, partialGate string) (result error) {
	origin := source.Origin
	root, rootBefore, err := nativeDebtDirectory(path, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(root, nil, rootBefore)) }()
	prep, prepBefore, err := nativeDebtDirectory(filepath.Join(path, "preparation-"+origin.UpdatePreparationSHA256), uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(prep, root, prepBefore)) }()
	exec, execBefore, err := nativeDebtDirectory(filepath.Join(path, "execution-"+origin.UpdateExecutionSHA256), uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeNativeRepairDebtOriginDirectory(exec, root, execBefore)) }()

	prepRaw, err := nativeRepairDebtOriginRecord(prep, "plan.json", origin.UpdatePreparationSHA256, uid, gid)
	if err != nil {
		return err
	}
	var plan nativeRepairDebtPublicPreparation
	if err := nativeDebtJSON(prepRaw, &plan); err != nil {
		return err
	}
	original := plan.Source.Artifact
	if !plan.RuntimeActivationPending || plan.Format != "deb" || plan.PackageName != source.PackageName || original.OS != "linux" || original.Architecture != "amd64" || original.Format != "deb" {
		return errors.New("native repair origin differs from the original Debian package identity")
	}
	if plan.SourceContract == nativeRepairFourPhaseContract || plan.SourceContract == nativeRepairThreePhaseContract {
		from, fromOK := nativeRepairDebtVersionNumbers(plan.Source.Version)
		to, toOK := nativeRepairDebtVersionNumbers(plan.Candidate.Version)
		if source.Schema != "syswarden-native-repair-source/v1" || source.DEBRemovalPolicy == "" || plan.Schema != "syswarden-native-update-preparation/v1" || !fromOK || !toOK || from[0] != 5 || to[0] != 5 || slices.Compare(from[:], to[:]) >= 0 || original.PackageName != plan.PackageName || plan.Candidate.Artifact.PackageName != plan.PackageName || plan.Source.Archive.DependenciesSHA256 != plan.Candidate.Archive.DependenciesSHA256 {
			return errors.New("cooperative repair preparation lacks a supported increasing Debian release pair")
		}
		member := func(path, sha string) bool {
			return slices.ContainsFunc(plan.Candidate.Archive.Members, func(m nativeRepairDebtMember) bool { return m.Path == path && m.Kind == "file" && m.SHA256 == sha })
		}
		if !member(nativeRepairDPKGPolicy, nativeDebtDigest([]byte(source.DEBRemovalPolicy))) || !member("opt/syswarden/bin/syswarden-cli", source.Tool.Executable.SHA256) {
			return errors.New("cooperative repair policy or helper differs from its original candidate")
		}
		if err := nativeRepairVerifyBundle(ctx, prep, "source", plan.Source, plan.SourceContract, uid, gid, roots); err != nil {
			return err
		}
		if err := nativeRepairVerifyBundle(ctx, prep, "candidate", plan.Candidate, nativeRepairThreePhaseContract, uid, gid, roots); err != nil {
			return err
		}
	} else {
		// Historical receipt compatibility uses the pinned public DEB and scripts.
		if plan.SourceContract != "historical-4.10.4-deb-noop-upgrade-v1" {
			return errors.New("native repair lacks independent signed Debian source-profile verification for this cooperative update")
		}
		approvedSchema := plan.Schema == "syswarden-native-update-preparation/v2" || (source.Schema != nativeRepairDebtSourceV2 && plan.Schema == "syswarden-native-update-preparation/v1")
		if !approvedSchema || plan.PackageName != "syswarden" || plan.Source.Version != "v4.10.4" || original.PackageName != "" || original.Filename != "syswarden_4.10.4_amd64.deb" || original.SHA256 != nativeRepairPublicDEBSHA256 {
			return errors.New("native repair relations require the published historical DEB update preparation")
		}
		if !slices.Equal(plan.Source.Archive.Scripts, nativeRepairPublicDEBScripts()) {
			return errors.New("native repair source scripts differ from the published Debian archive")
		}
		if original.Size <= 0 || original.Size > 1<<30 || !nativeDebtHex(plan.Source.ManifestSHA256) || !nativeDebtHex(plan.Source.SignatureSHA256) || !nativeDebtHex(plan.Source.Archive.MetadataSHA256) || plan.Source.Archive.DependenciesSHA256 != plan.Candidate.Archive.DependenciesSHA256 {
			return errors.New("native repair source archive bindings are incomplete")
		}
	}
	if !reflect.DeepEqual(plan.Candidate, origin.Artifact) {
		return errors.New("native repair candidate archive differs from its update preparation")
	}
	execRaw, err := nativeRepairDebtOriginRecord(exec, "execution-plan.json", origin.UpdateExecutionSHA256, uid, gid)
	if err != nil {
		return err
	}
	var execution nativeDebtExecution
	if err := nativeDebtJSON(execRaw, &execution); err != nil {
		return err
	}
	if execution.PreparationSHA256 != origin.UpdatePreparationSHA256 || execution.Mode != plan.Mode || execution.PackageName != plan.PackageName || execution.Format != plan.Format || execution.SourceContract != plan.SourceContract || len(execution.RPMContract) != 0 || !bytes.Equal(execution.Original, plan.Original) || execution.SourceArtifactSHA256 != original.SHA256 || execution.CandidateArtifactSHA256 != origin.Artifact.Artifact.SHA256 || execution.CandidateCLISHA256 != source.Tool.Executable.SHA256 {
		return errors.New("native repair update execution does not bind its exact preparation and candidate")
	}
	if plan.SourceContract == nativeRepairFourPhaseContract || plan.SourceContract == nativeRepairThreePhaseContract {
		hasLock := slices.ContainsFunc(plan.Source.Archive.Members, func(m nativeRepairDebtMember) bool { return m.Path == "usr/lib/syswarden/cron-writer.lock" })
		hasPolicy := slices.ContainsFunc(plan.Source.Archive.Members, func(m nativeRepairDebtMember) bool { return m.Path == nativeRepairDPKGPolicy })
		fence := ""
		if !hasLock {
			if hasPolicy {
				return errors.New("signed source admission cannot use the historical executable fence")
			}
			fence = nativeDebtHistoricalFence
		}
		if execution.SourceExecutableFence != fence {
			return errors.New("cooperative repair execution fence differs from its signed source")
		}
	}
	if _, err := nativeRepairDebtOriginRecord(exec, "terminal-closed.json", origin.TerminalClosureSHA256, uid, gid); err != nil {
		return err
	}
	if partialGate != "" {
		// Only the read-only partial observer supplies a gate. Its caller also
		// pins the original armed dispatcher's inode before and after this read.
		if err := nativeRepairDebtRecoveryGate(root, partialGate, uid, gid); err != nil {
			return err
		}
	} else if _, err := root.Lstat("active-hook"); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(ErrNativeRepairOriginActiveDispatcher, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := verifyNativeDebtExecution(exec, origin.UpdateExecutionSHA256, uid, gid); err != nil {
		return err
	}
	for _, record := range []struct {
		dir          *os.Root
		name, digest string
	}{
		{prep, "plan.json", origin.UpdatePreparationSHA256},
		{exec, "execution-plan.json", origin.UpdateExecutionSHA256},
		{exec, "terminal-closed.json", origin.TerminalClosureSHA256},
	} {
		if _, err := nativeRepairDebtOriginRecord(record.dir, record.name, record.digest, uid, gid); err != nil {
			return err
		}
	}
	return ctx.Err()
}
