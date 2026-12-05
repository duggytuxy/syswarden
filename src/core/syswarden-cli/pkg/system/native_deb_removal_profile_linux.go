//go:build linux

package system

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"os"
	"strings"

	"syswarden-cli/config"
)

//go:embed deb_removal_postinvoke.sh.in
var nativeDEBPostInvokeTemplate string

//go:embed deb_install_origin_hook.sh.in
var nativeDEBOriginHookTemplate string

const nativeDEBCLIDigestPlaceholder = "@CLI_SHA256@"

func nativeDEBRemovalFinishPolicy(cliSHA256 string) (string, error) {
	if !validSHA256(cliSHA256) {
		return "", errors.New("the Debian post-invoke policy needs the exact CLI digest")
	}
	var commands []string
	for line := range strings.SplitSeq(nativeDEBPostInvokeTemplate, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			commands = append(commands, line)
		}
	}
	command := strings.Join(commands, " ")
	if strings.Count(command, nativeDEBCLIDigestPlaceholder) != 1 {
		return "", errors.New("the Debian post-invoke template has no unique CLI binding")
	}
	hook := "post-invoke=" + strings.Replace(command, nativeDEBCLIDigestPlaceholder, cliSHA256, 1) + "\n"
	if len(hook) >= 1024 {
		return "", errors.New("the Debian post-invoke exceeds the dpkg configuration line limit")
	}
	return nativeRemovalAdmissionConfiguration + hook, nil
}

// Fresh origin requires the post-invoke profile. The updater can also inspect
// the original four-script profile after independent archive authentication.
func readNativeRemovalFinishDEB(ctx context.Context, file *os.File) (nativeUpdateArchive, error) {
	if ctx == nil || file == nil {
		return nativeUpdateArchive{}, errors.New("Debian removal needs an authenticated DEB")
	}
	if err := ctx.Err(); err != nil {
		return nativeUpdateArchive{}, err
	}
	inventory := newNativeUpdateInventory()
	inventory.format = packageFormatDEB
	inventory.debRemovalFinish = true
	if err := readNativeUpdateDEB(ctx, file, inventory); err != nil {
		return nativeUpdateArchive{}, err
	}
	return inventory.finish()
}

func attestNativeRemovalFinishArchive(archive nativeUpdateArchive) error {
	if !validNativeProductPackageName(archive.identity.name) || archive.identity.architecture != "amd64" || !strings.HasPrefix(archive.identity.version, "5.") {
		return errors.New("Debian post-invoke removal requires a v5 Linux AMD64 product package")
	}
	if _, err := nativeUpdateTarget("v"+archive.identity.version, packageFormatDEB, archive.identity.name); err != nil {
		return err
	}
	if _, present := nativeUpdateArchiveMember(archive, nativeActivationDescriptorPath); !present {
		return errors.New("Debian removal archive lacks the activation descriptor")
	}
	if _, present, err := nativeUpdateCronWriterMember(archive); err != nil || !present {
		return errors.Join(errors.New("Debian removal archive lacks the original scheduling custody"), err)
	}
	cli, ok := nativeUpdateArchiveMember(archive, qualificationPackageCLIPath)
	if !ok || cli.Kind != "file" || cli.Mode != 0750 || cli.Target != "" || cli.Size <= 0 || cli.Size > maximumStandalonePayloadBytes {
		return errors.New("Debian removal archive lacks its original CLI")
	}
	policy, err := nativeDEBRemovalFinishPolicy(cli.SHA256)
	if err != nil {
		return err
	}
	member, ok := nativeUpdateArchiveMember(archive, nativeRemovalAdmissionPath)
	if !ok || member.Kind != "file" || member.Mode != 0644 || member.Target != "" || member.Size != int64(len(policy)) || member.SHA256 != apkTransitionDigest([]byte(policy)) {
		return errors.New("Debian removal policy differs from the signed CLI and post-invoke contract")
	}
	return attestNativeDEBRemovalFinishScripts(archive, cli.SHA256)
}

func attestNativeDEBRemovalFinishScripts(archive nativeUpdateArchive, cliDigest string) error {
	name := archive.identity.name
	if strings.Count(nativeDEBOriginHookTemplate, nativeDEBCLIDigestPlaceholder) != 1 {
		return errors.New("the Debian fresh origin callback lacks a unique CLI binding")
	}
	origin := []byte("#!/bin/sh\n" + strings.Replace(nativeDEBOriginHookTemplate, nativeDEBCLIDigestPlaceholder, cliDigest, 1) + "\n")
	// Both builders render the same fresh branches and a package-specific
	// terminal. Pin the full branch so an early success cannot skip a marker.
	// These profile hashes are checked against both canonical generators.
	preinst := "cee48ef034acbe37223123d5827e347caa681e6a55443cf0cb9a0021ab9006db"
	terminal := "87d63afe4683704175c0dd34060b9e3dae37632da61755b941487b00ef3a8098"
	if name == "syswarden-base" {
		preinst = "c8668247b6a8a449efeacd40ee29fb61c4853f6438ec97b84dc950407bcf5af3"
		terminal = "af19a17a18244ca18b15e9e9b49018f5f1150fd1b425a02bdb2202db1d09c1cd"
	}
	for _, phase := range []string{"preinst", "postinst"} {
		script, ok := bytes.CutPrefix(archive.contents[phase], origin)
		if !ok || bytes.Count(script, []byte("syswarden_deb_origin_hook")) != 1 {
			return errors.New("Debian " + phase + " lacks its unique signed fresh origin callback")
		}
		const fresh = "\nif [ \"${SYSWARDEN_NATIVE_INSTALL_PHASE:-unknown}\" = fresh ]; then\n"
		const end = "\n    exit 0\nfi\n"
		_, rest, ok := bytes.Cut(script, []byte(fresh))
		if !ok || bytes.Contains(rest, []byte(fresh)) {
			return errors.New("Debian " + phase + " lacks its unique fresh install branch")
		}
		branch, _, ok := bytes.Cut(rest, []byte(end))
		expected := "f6667d66c97d37b92f2785f2ef3bbcf2f8e5416db967f97b1495504171befb30"
		if phase == "preinst" {
			expected = preinst
		}
		if !ok || apkTransitionDigest(branch) != expected {
			return errors.New("Debian " + phase + " fresh install callback is misplaced or malformed")
		}
	}
	prefix, body, err := parseDebianSignedTerminal(archive.contents["prerm"])
	if err != nil {
		return err
	}
	seal := "\n[ \"$?\" -eq 0 ] || exit 1\n" +
		"[ \"${DPKG_MAINTSCRIPT_PACKAGE:-}\" = \"" + name + "\" ] || exit 1\n" +
		"[ \"${DPKG_MAINTSCRIPT_NAME:-}\" = prerm ] || exit 1\n" +
		"case \"${1:-}\" in remove|purge) ;; *) exit 1 ;; esac\n" +
		"/opt/syswarden/bin/syswarden-cli internal-native-removal-seal || exit 1\n"
	if !bytes.HasSuffix(prefix, []byte(seal)) || bytes.Count(prefix, []byte("internal-native-removal-seal")) != 1 {
		return errors.New("Debian prerm lacks its unique package-bound removal seal")
	}
	if digest := apkTransitionDigest(body); digest != terminal && (name != "syswarden" || digest != debHistoricalTerminalSHA256) {
		return errors.New("Debian prerm embeds a different removal terminal program")
	}
	return nil
}

// The absence of an old postrm changes the callback sequence. Attest the
// complete generated scripts, including the upgrade dispatcher and its callers,
// before selecting that sequence. Only the archive CLI digest varies per build.
func attestNativeDEBPostInvokeUpdateScripts(archive nativeUpdateArchive) error {
	cli, ok := nativeUpdateArchiveMember(archive, qualificationPackageCLIPath)
	if !ok || !validSHA256(cli.SHA256) {
		return errors.New("Debian update callback profile lacks its authenticated CLI")
	}
	return config.NativeRepairVerifyDEBUpdateScripts(archive.identity.name, cli.SHA256, archive.contents)
}
