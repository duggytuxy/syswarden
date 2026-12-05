//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// An absent or v1 policy routes legacy installs normally. An original v2
// prerm or a still-active v2 preparation never falls through to the generic
// publisher because its dedicated policy disappeared or was downgraded.
func refuseDowngradedDebPreparation() error {
	if err := refuseDowngradedDebRepairPreparation(); err != nil {
		return err
	}
	for _, name := range []string{"syswarden", "syswarden-base"} {
		path := filepath.Join(debInstallOrigins, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := inspectDebPreparationFallback(path, name); err != nil {
			return err
		}
	}
	return nil
}

func inspectDebPreparationFallback(path, name string) (result error) {
	d, err := debFinishRootAt(path, false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	return checkDebPreparationFallback(d, name, "/", InspectRemovalTombstone)
}

func checkDebPreparationFallback(d *pinnedServiceDirectory, name, host string, inspectBarrier func() (bool, error)) error {
	if err := checkDebPreparedPublicationFallback(d, host, inspectBarrier); err != nil {
		return err
	}
	script := "var/lib/dpkg/info/" + name + ".prerm"
	path := filepath.Join(host, script)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var post debInstallPhase
	if _, err := nativeUpdateRead(d, "postinst.json", &post); err != nil {
		return err
	}
	live, err := debFinishNamedFile(path, 0755, 1<<20)
	if err != nil {
		return err
	}
	stored, present := post.Objects[script]
	if !present || stored.Generation == live.Generation {
		return errors.New("original Debian registration has lost its enrolled removal policy")
	}
	return nil
}

func checkDebPreparedPublicationFallback(d *pinnedServiceDirectory, host string, inspectBarrier func() (bool, error)) error {
	prepared, err := readDebPreparedBarrier(d)
	if err != nil {
		return err
	}
	attempt, err := readDebPreparedXattr[debPreparedAttempt](d.file, debPreparedAttemptAttribute)
	if err != nil {
		return err
	}
	if attempt != nil {
		if prepared == nil {
			return errors.New("preserve the outstanding Debian preparation after its policy changed")
		}
		stage := filepath.Join(host, filepath.Dir(RemovalTombstonePath), debPreparedStage)
		if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("preserve the committed Debian stage after its policy changed"), err)
		}
	}
	if prepared != nil {
		active, err := inspectBarrier()
		if err != nil || active {
			return errors.Join(errors.New("preserve the existing Debian preparation after its policy changed"), err)
		}
	}
	return nil
}

// An index only selects a generation. It can refuse an unsafe downgrade even
// when the current policy or signed inventory can no longer be revalidated.
// A retired CLI has no selected index, but an interrupted publication can
// still be witnessed by the original execution directory.
func refuseDowngradedDebRepairPreparation() (result error) {
	if _, err := os.Lstat("/" + qualificationPackageCLIPath); err == nil {
		for _, name := range []string{"syswarden", "syswarden-base"} {
			if _, err := os.Lstat("/var/lib/dpkg/info/" + name + ".prerm"); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			index, err := readDEBRepairIndex(name)
			if err != nil {
				return err
			}
			if index != nil {
				return errors.New("original Debian repair has lost its enrolled removal policy")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return visitDebRepairExecutions(func(d *pinnedServiceDirectory) error {
		return checkDebRepairExecutionFallback(d, "/", InspectRemovalTombstone)
	})
}

func visitDebRepairExecutions(check func(*pinnedServiceDirectory) error) (result error) {
	if _, err := os.Lstat(nativeRepairRoot); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	root, err := openNativeRepairRoot(false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	names, err := root.file.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 4096 {
		return errors.Join(errors.New("Debian repair custody inventory is unreadable or excessive"), err)
	}
	for _, name := range names {
		if strings.HasPrefix(name, "preparation-") && validSHA256(strings.TrimPrefix(name, "preparation-")) {
			continue
		}
		if !strings.HasPrefix(name, "execution-") || !validSHA256(strings.TrimPrefix(name, "execution-")) {
			return errors.New("unrecognized native repair custody during Debian recovery")
		}
		path := filepath.Join(nativeRepairRoot, name)
		d, err := openNativeUpdateDirectory(path)
		if err != nil {
			return err
		}
		checkErr := check(d)
		err = errors.Join(checkErr, attestRetainedDirectoryParent(path, d, false), closeAPKExecutionDirectory(d))
		if err != nil {
			return err
		}
	}
	return attestRetainedDirectoryParent(nativeRepairRoot, root, false)
}

func checkDebRepairExecutionFallback(d *pinnedServiceDirectory, host string, inspectBarrier func() (bool, error)) error {
	if err := checkDebPreparedPublicationFallback(d, host, inspectBarrier); err != nil {
		return err
	}
	var native nativeRepairNativeResult
	if _, err := nativeUpdateRead(d, "native-result.json", &native); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if native.Receipt == nil {
		return nil
	}
	if err := checkDebRepairFallbackPrerm(d, host, native); err != nil {
		return err
	}
	cli := filepath.Join(host, qualificationPackageCLIPath)
	if _, err := os.Lstat(cli); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	file, err := openDEBFinishOriginal(cli)
	if err != nil {
		return err
	}
	gen, err := debFinishFileGeneration(file)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(gen)
	if err != nil {
		return err
	}
	if native.Receipt.CLIGenerationSHA256 == apkTransitionDigest(raw) {
		return errors.New("original Debian repair has lost its enrolled removal policy")
	}
	return nil
}

// A closed repair binds the prerm bytes in its content-addressed execution
// plan, but only the aggregate inventory retains the prerm generation. A
// matching live script can refuse fallback without granting removal authority.
func checkDebRepairFallbackPrerm(d *pinnedServiceDirectory, host string, native nativeRepairNativeResult) error {
	var plan nativeRepairExecution
	raw, err := nativeUpdateRead(d, "execution-plan.json", &plan)
	if err != nil {
		return err
	}
	digest := apkTransitionDigest(raw)
	artifact := plan.Source.Origin.Artifact
	if native.ExecutionSHA256 != digest || filepath.Base(d.file.Name()) != "execution-"+digest || plan.Schema != nativeRepairReceiptExecutionSchema || !validNativeProductPackageName(plan.Source.PackageName) || artifact.Artifact.PackageName != plan.Source.PackageName || !validSHA256(artifact.Artifact.SHA256) || artifact.Artifact.SHA256 != native.Receipt.ArchiveSHA256 {
		return errors.New("Debian repair fallback lacks its bound execution plan")
	}
	script := filepath.Join(host, "var/lib/dpkg/info", plan.Source.PackageName+".prerm")
	if _, err := os.Lstat(script); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	live, err := debFinishNamedFile(script, 0755, 1<<20)
	if err != nil {
		return err
	}
	for _, member := range artifact.Archive.Scripts {
		if member.Name == "prerm" {
			if !validSHA256(member.SHA256) || member.Size <= 0 {
				return errors.New("invalid Debian repair prerm in the original plan")
			}
			if live.SHA256 == member.SHA256 && live.Bytes == member.Size {
				return errors.New("registered Debian prerm matches the repaired package with missing removal policy")
			}
			return nil
		}
	}
	return errors.New("original Debian repair omitted the registered prerm")
}

func debPreparationProfile() (_ bool, result error) {
	// RPM, APK and standalone preparations do not have a Debian hook.
	if _, err := os.Lstat("/" + nativeRemovalAdmissionPath); errors.Is(err, os.ErrNotExist) {
		return false, refuseDowngradedDebPreparation()
	} else if err != nil {
		return false, err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	guard, err := readNativeRemovalAdmissionPolicyBytes(reader)
	if err != nil {
		return false, err
	}
	if string(guard) == nativeRemovalAdmissionConfiguration {
		return false, refuseDowngradedDebPreparation()
	}
	installed, err := debFinishNamedFile("/"+qualificationPackageCLIPath, 0750, maximumAPKExecutionHelperBytes)
	if err != nil {
		return false, err
	}
	expected, err := nativeDEBRemovalFinishPolicy(installed.SHA256)
	if err != nil || expected != string(guard) {
		return false, errors.Join(errors.New("preserve the unrecognized Debian removal policy"), err)
	}
	return true, nil
}

func debPreparedRunningCLI(original debFinishFile) (result error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	running, err := inspectDEBFinishFile(file, 0750, maximumAPKExecutionHelperBytes)
	if err != nil || running != original {
		return errors.Join(errors.New("Debian preparation requires the enrolled original CLI"), err)
	}
	return nil
}

func confirmDebPreparedHandoff(origin nativeDEBFinishOrigin, expected *debPreparedHandoff) error {
	current, err := observeDebPreparedHandoff(origin, false)
	if err != nil {
		return err
	}
	if (current == nil) != (expected == nil) || current != nil && *current != *expected {
		return errors.New("authenticated Debian preparation or retention changed before native teardown")
	}
	return nil
}

// DebianRemovalPreparation identifies which writer boundary the caller reached.
type DebianRemovalPreparation uint8

const (
	DebianRemovalNotApplicable DebianRemovalPreparation = iota
	DebianOperatorPrepared
	DebianNativeQuiesced
)

// CoordinateDebianRemovalPreparation handles the operator command only for the
// enrolled Debian hook profile. A genuine native prerm continues through its
// normal teardown after the original actor, marker and writer fence are checked.
func CoordinateDebianRemovalPreparation(ctx context.Context, quiesce func(func() error) error) (_ DebianRemovalPreparation, result error) {
	applies, err := debPreparationProfile()
	if err != nil || !applies {
		return DebianRemovalNotApplicable, err
	}
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return DebianRemovalNotApplicable, err
	}
	defer cancel()
	if quiesce == nil {
		return DebianRemovalNotApplicable, errors.New("missing Debian preparation writer boundary")
	}
	if root := os.Getenv("DPKG_ROOT"); root != "" && root != "/" {
		return DebianRemovalNotApplicable, errors.New("Debian preparation requires the original root")
	}
	if db := os.Getenv("DPKG_ADMINDIR"); db != "" && db != "/var/lib/dpkg" {
		return DebianRemovalNotApplicable, errors.New("Debian preparation requires the original database")
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return DebianRemovalNotApplicable, err
	}
	defer func() { result = errors.Join(result, backend.close()) }()
	if os.Getenv("DPKG_MAINTSCRIPT_NAME") != "" || os.Getenv("DPKG_MAINTSCRIPT_PACKAGE") != "" {
		return DebianNativeQuiesced, withDebNativePrerm(ctx, backend, func(dir *pinnedServiceDirectory, prerm debNativePrerm) error {
			if err := confirmDebPreparedHandoff(prerm.intent.Origin, prerm.intent.Prepared); err != nil {
				return err
			}
			return quiesce(func() error {
				if err := refusePendingWireGuardPolicyForRemoval(); err != nil {
					return err
				}
				return beginSSHRemovalWithPublisher(func() error {
					if err := backend.attestManagerLock(prerm.intent.Manager.PID); err != nil {
						return err
					}
					_, err := prerm.barrier(dir, true)
					return err
				})
			})
		})
	}
	return DebianOperatorPrepared, backend.withLease(ctx, backend.origin, func() error {
		if _, err := os.Lstat(debFinishRoot); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("preserve existing Debian transaction custody"), err)
		}
		var selected string
		for _, name := range []string{"syswarden", "syswarden-base"} {
			_, err := os.Lstat(filepath.Join("/var/lib/dpkg/info", name+".prerm"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if selected != "" {
				return errors.New("ambiguous registered Debian product identity")
			}
			selected = name
		}
		origin, err := readNativeDEBFinishInstallationOrigin(ctx, selected)
		if err != nil {
			return err
		}
		if err := debPreparedRunningCLI(origin.InstalledCLI); err != nil {
			return err
		}
		if err := quiesce(func() error {
			if err := refusePendingWireGuardPolicyForRemoval(); err != nil {
				return err
			}
			return beginSSHRemovalWithPublisher(func() error {
				_, err := observeDebPreparedHandoff(origin, true)
				return err
			})
		}); err != nil {
			return err
		}
		// Keep the complete archive inventory requirement while the operator
		// reviews configuration. Its native prerm owns subsequent retirement.
		verified, err := readNativeDEBFinishInstallationOrigin(ctx, selected)
		if err != nil || verified != origin {
			return errors.Join(errors.New("preserve Debian preparation because the original installed package inventory changed"), err)
		}
		current, err := observeDebPreparedHandoff(origin, false)
		if err != nil || current == nil {
			return errors.Join(errors.New("Debian writer-fenced preparation still requires verification"), err)
		}
		return backend.named()
	})
}
