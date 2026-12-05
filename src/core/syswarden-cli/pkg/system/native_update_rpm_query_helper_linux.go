//go:build linux

package system

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// The helper enters private namespaces itself before changing mount flags, even
// if invoked directly. All database descriptors belong to its parent and are
// CLOEXEC; only a read-only descriptor for the scratch directory is inherited.
func RunNativeRPMQueryHelper(scratch string) error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || filepath.Dir(scratch) != "/run" || !strings.HasPrefix(filepath.Base(scratch), "syswarden-rpm-query-") || filepath.Clean(scratch) != scratch {
		return errors.New("native query helper requires exact private root custody")
	}
	if err := nativeRPMQueryParents("/", scratch, 0, 0); err != nil {
		return err
	}
	held := os.NewFile(3, "native-query-scratch")
	if held == nil {
		return errors.New("native query scratch descriptor is absent")
	}
	defer held.Close()
	info, err := held.Stat()
	if err != nil {
		return err
	}
	id, err := nativeRPMQueryInfo(info, 0, 0, true)
	if err != nil || id.Mode != 0700 {
		return errors.Join(errors.New("native query scratch is not private"), err)
	}
	flags, err := unix.FcntlInt(held.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.Join(errors.New("native query scratch descriptor is not read-only"), err)
	}
	named, err := os.Lstat(scratch)
	if err != nil || !os.SameFile(info, named) {
		return errors.Join(errors.New("native query scratch name changed"), err)
	}
	if err = confineNativeRPMQueryScratch(scratch, int(held.Fd())); err != nil {
		return err
	}
	// No writable descriptor for a source database is passed through exec.
	unix.CloseOnExec(int(held.Fd()))
	return unix.Exec("/usr/bin/python3", []string{"/usr/bin/python3", "-I", "-B", "-S", "-c", nativeRPMQueryPython, scratch}, []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + scratch + "/home", "TMPDIR=" + scratch + "/tmp"})
}

func confineNativeRPMQueryScratch(scratch string, fd int) (result error) {
	stage := "namespace unshare"
	defer func() {
		if result != nil {
			result = fmt.Errorf("native query confinement at %s: %w", stage, result)
		}
	}()
	runtime.LockOSThread()
	originalMount, err := os.Readlink("/proc/thread-self/ns/mnt")
	if err != nil {
		return err
	}
	originalNetwork, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	// Never restore this thread to the Go pool. Success immediately execs; a
	// returned error terminates the dedicated helper without native dispatch.
	if err := unix.Unshare(unix.CLONE_NEWNS | unix.CLONE_NEWNET | unix.CLONE_FS); err != nil {
		return fmt.Errorf("native query namespaces unavailable: %w", err)
	}
	currentMount, err := os.Readlink("/proc/thread-self/ns/mnt")
	if err != nil || currentMount == originalMount {
		return errors.Join(errors.New("mount namespace was not separated"), err)
	}
	currentNetwork, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || currentNetwork == originalNetwork {
		return errors.Join(errors.New("network namespace was not separated"), err)
	}
	stage = "scratch descriptor in new namespace"
	if err := nativeRPMQueryParents("/", scratch, 0, 0); err != nil {
		return err
	}
	currentFD, err := reopenNativeRPMQueryScratch(scratch, fd)
	if err != nil {
		return err
	}
	defer unix.Close(currentFD)
	if err := nativeRPMQueryParents("/", scratch, 0, 0); err != nil {
		return err
	}
	stage = "private propagation"
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	stage = "scratch bind mount"
	if err := unix.Mount(fmt.Sprintf("/proc/thread-self/fd/%d", currentFD), scratch, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	stage = "recursive readonly mount"
	if err := unix.MountSetattr(unix.AT_FDCWD, "/", unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
		return err
	}
	stage = "private writable mount"
	if err := unix.MountSetattr(unix.AT_FDCWD, scratch, 0, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY, Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC}); err != nil {
		return err
	}
	stage = "mount flag verification"
	var flags unix.Statfs_t
	if err := unix.Statfs("/", &flags); err != nil || flags.Flags&unix.ST_RDONLY == 0 {
		return errors.Join(errors.New("native query root did not become read-only"), err)
	}
	if err := unix.Statfs(scratch, &flags); err != nil || flags.Flags&unix.ST_RDONLY != 0 {
		return errors.Join(errors.New("native query private scratch is not writable"), err)
	}
	stage = "scratch mount identity"
	var current unix.Stat_t
	if err := unix.Lstat(scratch, &current); err != nil {
		return err
	}
	var held unix.Stat_t
	if err := unix.Fstat(fd, &held); err != nil || current.Mode&unix.S_IFMT != unix.S_IFDIR || current.Dev != held.Dev || current.Ino != held.Ino {
		return errors.Join(errors.New("native query writable mount lost exact scratch identity"), err)
	}
	// Empty capability bounds and no-new-privileges prevent later remounts or
	// privilege recovery by native helpers. Root ownership alone cannot write a
	// read-only mount, including chmod/chown/xattr operations Landlock omits.
	if now, err := os.Readlink("/proc/thread-self/ns/mnt"); err != nil || now != currentMount {
		return errors.Join(errors.New("mount namespace changed while binding scratch"), err)
	}
	if now, err := os.Readlink("/proc/thread-self/ns/net"); err != nil || now != currentNetwork {
		return errors.Join(errors.New("network namespace changed while binding scratch"), err)
	}
	stage = "no-new-privileges"
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	stage = "ambient capability drop"
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return err
	}
	stage = "capability bounding drop"
	for capability := 0; capability < 64; capability++ {
		err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(capability), 0, 0, 0)
		if errors.Is(err, unix.EINVAL) {
			break
		}
		if err != nil {
			return err
		}
	}
	// Linux securebits: NOROOT and NO_SETUID_FIXUP, both locked.
	stage = "locked securebits"
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, 15, 0, 0, 0); err != nil {
		return err
	}
	stage = "effective capability drop"
	data := [2]unix.CapUserData{}
	if err := unix.Capset(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &data[0]); err != nil {
		return err
	}
	stage = "Landlock write restriction"
	if err := restrictNativeRPMQueryWrites(currentFD); err != nil {
		return err
	}
	stage = "seccomp filter"
	return restrictNativeRPMQuerySyscalls()
}

// An FD retained across unshare still refers to its original mount namespace.
// Linux rejects binding that old mount into the new namespace. Reopen through
// the new namespace with no symlink traversal, then prove the same held inode.
func reopenNativeRPMQueryScratch(scratch string, originalFD int) (int, error) {
	var before, after, current unix.Stat_t
	if err := unix.Fstat(originalFD, &before); err != nil {
		return -1, err
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, scratch, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return -1, err
	}
	same := func(a, b unix.Stat_t) bool {
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
	}
	first := unix.Fstat(fd, &current)
	last := unix.Fstat(originalFD, &after)
	if first != nil || last != nil || before.Mode&unix.S_IFMT != unix.S_IFDIR || !same(before, current) || !same(before, after) {
		return -1, errors.Join(errors.New("private scratch changed during namespace reopen"), first, last, unix.Close(fd))
	}
	return fd, nil
}

//go:embed native_update_rpm_dnf4_selection.py
var nativeRPMDNF4SelectionPython string

//go:embed native_update_rpm_runtime_inputs.py
var nativeRPMRuntimeInputsPython string

//go:embed native_rpm_rescue_vendor.py
var nativeRPMRescueVendorPython string

var nativeRPMQueryPython = `
import os, sys, stat, json, hashlib, ctypes, re, struct, importlib.util, base64
root = sys.argv[1]
# Verify the actual post-exec interpreter boundary before loading native DNF.
with open("/proc/self/status", encoding="ascii") as state:
    status = dict(line.rstrip("\n").split(":", 1) for line in state if ":" in line)
if any(int(status[name].strip(), 16) for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")) or status["NoNewPrivs"].strip() != "1":
    raise RuntimeError("native query interpreter retained privilege")
if not os.statvfs("/").f_flag & os.ST_RDONLY or os.statvfs(root).f_flag & 15 != 14:
    raise RuntimeError("native query interpreter lost its mount boundary")
if sys.version_info[:2] != (3, 12):
    raise RuntimeError("unqualified native query Python version")
# -I -S excludes user and global site startup, including executable .pth files.
sys.path.extend(("/usr/lib/python3.12/site-packages", "/usr/lib64/python3.12/site-packages"))
import dnf, dnf.conf, dnf.const, hawkey, rpm
if dnf.const.VERSION != "4.20.0":
    raise RuntimeError("unqualified native query DNF version")
if rpm.__version__ != "4.19.1.1":
    raise RuntimeError("unqualified native query RPM version")
if os.path.lexists("/root/.rpmmacros") or os.path.lexists("/root/.rpmrc"):
    raise RuntimeError("administrator RPM startup requires separate qualification")
# This query supports the attested current RPM SQLite layout only. The macro is
# process-local; no native configuration or source database is rewritten.
rpm.addMacro("_dbpath", "/usr/lib/sysimage/rpm")

` + nativeRPMRuntimeInputsPython + `
# Only public RPM 4.19 APIs are bound. Neither opaque object is a Python-owned
# pointer or a reconstructed C structure. The borrowed qva global stays owned
# by the retained library; the verifier documents it unused but requires nonnull.
def native_verifier_api():
    rpmlib = ctypes.CDLL("/usr/lib64/librpm.so.10.0.2", use_errno=True)
    rpmio = ctypes.CDLL("/usr/lib64/librpmio.so.10.0.2", use_errno=True)
    pointer, integer, flags, string = ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_char_p
    signatures = (
        (rpmlib, "rpmtsCreate", pointer, []),
        (rpmlib, "rpmtsFree", pointer, [pointer]),
        (rpmlib, "rpmtsSetRootDir", integer, [pointer, string]),
        (rpmlib, "rpmtsRootDir", string, [pointer]),
        (rpmlib, "rpmtsSetVSFlags", flags, [pointer, flags]),
        (rpmlib, "rpmtsVSFlags", flags, [pointer]),
        (rpmlib, "rpmtsSetVfyFlags", flags, [pointer, flags]),
        (rpmlib, "rpmtsVfyFlags", flags, [pointer]),
        (rpmlib, "rpmtsSetVfyLevel", integer, [pointer, integer]),
        (rpmlib, "rpmtsVfyLevel", integer, [pointer]),
        (rpmlib, "rpmtsGetDBMode", integer, [pointer]),
        (rpmlib, "rpmVerifySignatures", integer, [pointer, pointer, pointer, string]),
        (rpmio, "fdDup", pointer, [integer]),
        (rpmio, "Fclose", integer, [pointer]),
        (rpmio, "rpmlogSetMask", integer, [integer]),
    )
    for library, name, result, arguments in signatures:
        function = getattr(library, name)
        function.restype, function.argtypes = result, arguments
    qva = ctypes.addressof(ctypes.c_byte.in_dll(rpmlib, "rpmQVKArgs"))
    return rpmlib, rpmio, qva

def native_package_verification(fd, request):
    # This private diagnostic records the actual API result, not a semantic
    # signature classification. Parser, trust and integrity failures stay distinct
    # only when the separately controlled native fixture establishes the cause.
    def report(stage, error, code=None):
        try:
            number = getattr(error, "errno", None)
            if type(number) is not int: number = None
            record = {"schema":"syswarden-rpm-query-verifier-failure/v1", "stage":stage,
                      "artifact_role":request["role"], "artifact_sha256":request["artifact"]["sha256"],
                      "error_type":type(error).__name__, "errno":number,
                      "native_verifier_return_code":code, "native_signature_refusal_attributed":False}
            sys.stderr.write(json.dumps(record, separators=(",", ":")) + "\n")
        except Exception:
            pass
    rpmlib, rpmio, qva = native_verifier_api()
    transaction = native_fd = old_mask = original_offset = None
    primary = None
    code = None
    stage = "rpm-verifier-transaction"
    try:
        transaction = rpmlib.rpmtsCreate()
        if not transaction: raise RuntimeError("native verifier transaction is absent")
        if rpmlib.rpmtsSetRootDir(transaction, os.fsencode(root)) != 0:
            raise RuntimeError("native verifier root was refused")
        rpmlib.rpmtsSetVSFlags(transaction, 0)
        rpmlib.rpmtsSetVfyFlags(transaction, 0)
        rpmlib.rpmtsSetVfyLevel(transaction, 3)
        def policy():
            if (rpmlib.rpmtsRootDir(transaction) != os.fsencode(root + "/") or
                rpmlib.rpmtsVSFlags(transaction) != 0 or rpmlib.rpmtsVfyFlags(transaction) != 0 or
                rpmlib.rpmtsVfyLevel(transaction) != 3 or rpmlib.rpmtsGetDBMode(transaction) != os.O_RDONLY):
                raise RuntimeError("native verifier policy differs")
        policy()
        stage = "rpm-verifier-offset"
        original_offset = os.lseek(fd, 0, os.SEEK_CUR)
        if os.lseek(fd, 0, os.SEEK_SET) != 0: raise RuntimeError("native verifier offset differs")
        stage = "rpm-verifier-fd-conversion"
        native_fd = rpmio.fdDup(fd)
        if not native_fd: raise OSError(ctypes.get_errno(), "native verifier descriptor is absent")
        stage = "rpm-verifier-log-mask"
        old_mask = rpmio.rpmlogSetMask(0)
        if not 0 < old_mask <= 255: raise RuntimeError("native verifier log mask is unavailable")
        # WARNING and more severe only. The process still rejects any stderr;
        # no localized native output is parsed or used as authentication.
        rpmio.rpmlogSetMask(31)
        if rpmio.rpmlogSetMask(0) != 31: raise RuntimeError("native verifier log mask differs")
        stage = "rpm-full-verification"
        code = rpmlib.rpmVerifySignatures(qva, transaction, native_fd, b"retained-package")
        if code != 0: raise RuntimeError("native full-package verification refused")
        stage = "rpm-verifier-completion"
        policy()
        consumed = os.lseek(fd, 0, os.SEEK_CUR)
        if consumed != request["artifact"]["size"]: raise RuntimeError("native verifier did not consume exact artifact")
    except BaseException as error:
        primary = error
        report(stage, error, code)
    finally:
        # Every owned resource is handled once, even after another cleanup error.
        # Preserve the original failure object while recording later failures.
        if old_mask is not None and 0 < old_mask <= 255:
            try:
                rpmio.rpmlogSetMask(old_mask)
                if rpmio.rpmlogSetMask(0) != old_mask: raise RuntimeError("native verifier log mask was not restored")
            except BaseException as error:
                report("rpm-verifier-log-restore", error)
                if primary is None: primary = error
        if native_fd:
            try:
                if rpmio.Fclose(native_fd) != 0: raise RuntimeError("native verifier descriptor close failed")
            except BaseException as error:
                report("rpm-verifier-fd-close", error)
                if primary is None: primary = error
        if original_offset is not None:
            try:
                if os.lseek(fd, original_offset, os.SEEK_SET) != original_offset:
                    raise RuntimeError("native verifier offset was not restored")
            except BaseException as error:
                report("rpm-verifier-offset-restore", error)
                if primary is None: primary = error
        if transaction:
            try:
                if rpmlib.rpmtsFree(transaction): raise RuntimeError("native verifier transaction close failed")
            except BaseException as error:
                report("rpm-verifier-transaction-close", error)
                if primary is None: primary = error
    if primary is not None: raise primary
    return {"method":"rpmVerifySignatures", "vs_flags":0, "vfy_flags":0,
            "required_level":3, "return_code":0, "consumed_bytes":consumed}

# Fixed RPM 4.19 native header view. No package operations are permitted.
def native_package_header(transaction, fd, request):
    def report(stage, error):
        # This private context identifies a failed boundary, never authentication.
        try:
            number = getattr(error, "errno", None)
            if type(number) is not int: number = None
            record = {"schema":"syswarden-rpm-query-native-failure/v1", "stage":stage,
                      "artifact_role":request["role"], "artifact_sha256":request["artifact"]["sha256"],
                      "error_type":type(error).__name__, "errno":number,
                      "native_signature_refusal_attributed":False}
            sys.stderr.write(json.dumps(record, separators=(",", ":")) + "\n")
        except Exception:
            # Diagnostic transport cannot replace or suppress the original failure.
            pass
    try:
        native_fd = rpm.fd(fd)
    except Exception as error:
        report("rpm-fd-conversion", error)
        raise
    failed = False
    try:
        return transaction.hdrFromFdno(native_fd)
    except Exception as error:
        failed = True
        report("rpm-header-verification", error)
        raise
    finally:
        try:
            native_fd.close()
        except Exception as error:
            report("rpm-fd-close", error)
            if not failed: raise

` + nativeRPMDNF4SelectionPython + nativeRPMRescueVendorPython + `

def installed_headers(requests, solver=None):
    selection = None
    file_headers = []
    kinds = {}
    for tag in "NAME VERSION RELEASE ARCH PREIN POSTIN PREUN POSTUN PRETRANS POSTTRANS PREUNTRANS POSTUNTRANS VERIFYSCRIPT".split(): kinds[tag] = "string"
    for tag in "EPOCH PREINFLAGS POSTINFLAGS PREUNFLAGS POSTUNFLAGS PRETRANSFLAGS POSTTRANSFLAGS PREUNTRANSFLAGS POSTUNTRANSFLAGS VERIFYSCRIPTFLAGS".split(): kinds[tag] = "number"
    for tag in "DIRNAMES BASENAMES PREINPROG POSTINPROG PREUNPROG POSTUNPROG PRETRANSPROG POSTTRANSPROG PREUNTRANSPROG POSTUNTRANSPROG VERIFYSCRIPTPROG".split(): kinds[tag] = "strings"
    for tag in "DIRINDEXES FILESTATES".split(): kinds[tag] = "numbers"
    for prefix in ("TRIGGER", "FILETRIGGER", "TRANSFILETRIGGER"):
        for suffix in ("NAME", "VERSION", "SCRIPTS", "SCRIPTPROG"): kinds[prefix+suffix] = "strings"
        for suffix in ("FLAGS", "INDEX", "SCRIPTFLAGS"): kinds[prefix+suffix] = "numbers"
        if prefix != "TRIGGER": kinds[prefix+"PRIORITIES"] = "numbers"
    total = 0
    def serialize(header):
        nonlocal total
        tags = {}
        present = set(header.keys())
        for name, kind in sorted(kinds.items()):
            tag = getattr(rpm, "RPMTAG_"+name)
            item = {"kind":kind,"present":tag in present,"strings":[],"numbers":[]}
            if item["present"]:
                value = header[tag]
                if kind in ("string", "number"): values = [value]
                else:
                    if not isinstance(value, (list,tuple)): raise RuntimeError("native header array has wrong type: "+name)
                    values = value
                if not values or len(values) > 65536: raise RuntimeError("native header array exceeds bound: "+name)
                if kind.startswith("string"):
                    for value in values:
                        if not isinstance(value, str): raise RuntimeError("native header string has wrong type: "+name)
                        wire = value.encode("utf-8", "surrogateescape")
                        if len(wire) > 1048576 or b"\0" in wire: raise RuntimeError("native header string exceeds bound: "+name)
                        total += len(wire)
                        if total > 8388608: raise RuntimeError("native header aggregate exceeds bound")
                        item["strings"].append(base64.b64encode(wire).decode("ascii"))
                else:
                    if any(type(value) is not int or value < 0 or value > 4294967295 for value in values): raise RuntimeError("native header integer has wrong type: "+name)
                    total += len(values) * 4
                    if total > 8388608: raise RuntimeError("native header aggregate exceeds bound")
                    item["numbers"] = list(values)
            tags[name] = item
        def scalar(name, default=""):
            values = tags[name]["strings"]
            return base64.b64decode(values[0]).decode("utf-8") if values else default
        epoch = tags["EPOCH"]["numbers"]
        key = "\t".join((scalar("NAME"), str(epoch[0] if epoch else 0), scalar("VERSION"), scalar("RELEASE"), scalar("ARCH", "(none)")))
        return key, {"tags":tags}
    result = []
    packages = []
    transaction = rpm.TransactionSet(root)
    # Header inspection does not require a signature or consume the payload.
    # Each retained package must pass the separate full verifier below first.
    transaction.setVSFlags(0)
    try:
        for header in transaction.dbMatch():
            if len(result) >= 8192: raise RuntimeError("installed header inventory exceeds bound")
            result.append(serialize(header))
        for index, request in enumerate(requests):
            if request["role"] != ("source", "candidate")[index]: raise RuntimeError("package roles differ")
            logical = request["path"]
            if not os.path.isabs(logical) or logical.startswith("//") or os.path.normpath(logical) != logical or os.path.basename(logical) != request["artifact"]["filename"]: raise RuntimeError("noncanonical package query input")
            if logical.startswith("/var/backups/syswarden-native-updates-v1/"):
                path = root + logical
            else:
                if request["artifact"].get("package_name") not in ("syswarden-base", "syswarden"): raise RuntimeError("external RPM preflight requires an explicit product identity")
                path = os.path.join(root, "preflight-bundles", request["role"], os.path.basename(logical))
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                def retained():
                    state = os.fstat(fd)
                    named = os.lstat(path)
                    if not stat.S_ISREG(state.st_mode) or state.st_uid or state.st_gid or state.st_nlink != 1 or stat.S_IMODE(state.st_mode) != 0o400 or state.st_size != request["artifact"]["size"] or not 0 < state.st_size <= 67108864 or (state.st_dev, state.st_ino) != (named.st_dev, named.st_ino): raise RuntimeError("copied package identity differs")
                    digest = hashlib.sha256()
                    offset = 0
                    while offset < state.st_size:
                        chunk = os.pread(fd, min(262144, state.st_size-offset), offset)
                        if not chunk: raise RuntimeError("copied package is truncated")
                        digest.update(chunk)
                        offset += len(chunk)
                    if digest.hexdigest() != request["artifact"]["sha256"]: raise RuntimeError("copied package authentication differs")
                    return (state.st_dev,state.st_ino,state.st_mode,state.st_uid,state.st_gid,state.st_nlink,state.st_size,state.st_mtime_ns,state.st_ctime_ns)
                before = retained()
                verification = native_package_verification(fd, request)
                header = native_package_header(transaction, fd, request)
                key, wire = serialize(header)
                packages.append({"input":request,"header":wire,"verification":verification})
                if solver is not None:
                    file_headers.append(header)
                    if index == 1:
                        selection = resolve_dnf4_base_upgrade(solver, fd, 4, path, requests, transaction, file_headers)
                if retained() != before: raise RuntimeError("copied package changed during native inspection")
            finally:
                os.close(fd)
    finally:
        transaction.closeDB()
    result.sort(key=lambda entry: entry[0])
    return [entry[1] for entry in result], packages, selection

def query():
    with open(root + "/query-packages.json", "rb") as request_file:
        request_wire = request_file.read(16385)
    if len(request_wire) > 16384: raise RuntimeError("package query request exceeds bound")
    requests = json.loads(request_wire)
    if requests is None: requests = []
    if not isinstance(requests, list) or len(requests) not in (0, 2): raise RuntimeError("package query requires both artifacts")
    # Only external bundle pairs from the cooperative base preflight request a solve.
    external = [not item["path"].startswith("/var/backups/syswarden-native-updates-v1/") for item in requests]
    resolve_upgrade = bool(external) and all(external)
    if any(external) and not resolve_upgrade:
        raise RuntimeError("mixed journal and preflight package inputs")
    conf = dnf.conf.Conf()
    conf.read("/etc/dnf/dnf.conf")
    if conf.installroot != "/" or conf.persistdir != "/var/lib/dnf":
        raise RuntimeError("alternate native history authority is unsupported")
    plugin_policy = dnf4_plugin_policy_inputs(conf) if resolve_upgrade else None
    conf.installroot = root
    conf.persistdir = root + "/var/lib/dnf"
    conf.cachedir = root + "/var/cache/dnf"
    conf.logdir = root + "/var/log"
    conf.plugins = False
    conf.cacheonly = True
    if resolve_upgrade:
        conf.install_weak_deps = False
    conf.reposdir = [root + "/etc/yum.repos.d"]
    conf.varsdir = []
    # Use the already copied RPM DB for release substitution as well.
    conf.releasever = dnf.rpm.detect_releasever(root)

    rows = []
    row_bytes = 0
    with dnf.Base(conf=conf) as base:
        base.fill_sack(load_system_repo=True, load_available_repos=False)
        for package in base.sack.query().installed():
            fields = [package.name, str(package.epoch), package.version, package.release, package.arch, package.reason]
            if any(not isinstance(value, str) or not value or len(value) > 512 or any(c in value for c in "\t\n\r\0") for value in fields):
                raise RuntimeError("native query row is malformed")
            wire = "\t".join(fields)
            row_bytes += len(wire.encode("utf-8"))
            if len(rows) >= 8192 or row_bytes > 8388608: raise RuntimeError("native reason aggregate exceeds bound")
            rows.append(wire)
        if resolve_upgrade:
            return sorted(rows), *installed_headers(requests, solver=base), plugin_policy
    return sorted(rows), *installed_headers(requests), None

# Warm only the copied databases. The accepted second query must use the exact
# retained loader/module/configuration graph and reproduce the native result.
warm = query()
policy = warm[-1]
before = inputs(policy)
# Watching every retained parent detects an inode swap followed by restoration,
# including equal-byte substitutions whose original file metadata is unchanged.
libc = ctypes.CDLL(None, use_errno=True)
watch = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
if watch < 0:
    raise OSError(ctypes.get_errno(), "native query runtime watch unavailable")
parents = set()
watch_dirs = {os.path.dirname(item["path"]) for item in before}
if policy is not None:
    watch_dirs.update(policy[3])
for parent in watch_dirs:
    while True:
        parents.add(parent)
        if parent == "/": break
        parent = os.path.dirname(parent)
for parent in sorted(parents):
    # ATTRIB, MODIFY, CLOSE_WRITE, CREATE, DELETE, DELETE_SELF, MOVE_SELF,
    # MOVED_FROM and MOVED_TO. Access/open events are intentionally excluded.
    if libc.inotify_add_watch(watch, os.fsencode(parent), 0x01000FCE) < 0:
        raise OSError(ctypes.get_errno(), "native query runtime watch refused")
if before != inputs(policy):
    raise RuntimeError("native query inputs changed before watched query")
rows, headers, packages, selection, observed_policy = query()
try:
    event = os.read(watch, 16384)
except BlockingIOError:
    event = b""
if event:
    raise RuntimeError("native query runtime parent changed")
if warm != (rows, headers, packages, selection, observed_policy):
    raise RuntimeError("native query changed between private observations")
if before != inputs(policy):
    raise RuntimeError("native query implementation or configuration changed")
stopped_plugins = None
if os.path.exists(os.path.join(root, "stopped-plugin-review-v1")):
    if policy is None or selection is None:
        raise ValueError("configured plugin inspection requires the cooperative base pair")
    cfg = dnf.conf.Conf()
    cfg.read("/etc/dnf/dnf.conf")
    if dnf4_plugin_policy_inputs(cfg) != policy:
        raise ValueError("DNF4 discovery inputs changed")
    cfg.installroot = root
    cfg.persistdir = root + "/var/lib/dnf"
    cfg.cachedir = root + "/var/cache/dnf"
    cfg.logdir = root + "/var/log"
    cfg.cacheonly = True
    cfg.reposdir = [root + "/etc/yum.repos.d"]
    cfg.varsdir = []
    cfg.releasever = dnf.rpm.detect_releasever(root)
    # Command plugins import the native CLI and register aliases on its instance.
    import dnf.cli.cli, dnf.cli.main, secrets, socket
    with dnf.Base(conf=cfg) as plugin_base:
        cli = dnf.cli.cli.Cli(plugin_base)
        plugin_base.init_plugins(cli=cli)
        roster = dnf4_stock_plugin_origins(plugin_base, policy, cli)
        extra = inputs(policy, alma_trigger_inputs())
        known = {entry["path"]:entry for entry in extra}
        if (any(known.get(entry["path"]) != entry for entry in before) or
                dnf4_stock_plugin_origins(plugin_base, policy, cli) != roster or inputs(policy, alma_trigger_inputs()) != extra):
            raise ValueError("configured DNF4 plugin implementation changed")
        vendor_headers = alma_signed_trigger_headers(root, extra)
        backup_rpm = rpm.TransactionSet(root)
        try:
            unclaimed = all(next(iter(backup_rpm.dbMatch(tag, "/var/backups")), None) is None for tag in ("basenames", "providename"))
        finally:
            backup_rpm.closeDB()
        stopped_plugins = {"plugins":roster,"inputs":extra,"vendor_headers":vendor_headers,"backup_parent_unclaimed":unclaimed}
try:
    event = os.read(watch, 16384)
except BlockingIOError:
    event = b""
os.close(watch)
if event:
    raise RuntimeError("native query runtime changed during final validation")
if not rows or len(rows) != len(set(rows)):
    raise RuntimeError("native query package inventory is incomplete")
reply = {"schema":"syswarden-native-rpm-query-v4","rows":"\n".join(sorted(rows))+"\n","inputs":before,"headers":headers,"packages":packages}
if stopped_plugins is not None:
    reply["stopped_plugins"] = stopped_plugins
if selection is not None:
    reply["selection"] = selection
print(json.dumps(reply, sort_keys=True, separators=(",",":")))
`
