"""Verify installed AlmaLinux 10 trigger owners and direct executables with librpm."""

import ctypes
import hashlib
import re
import os
import stat


# The certificate at the published AlmaLinux 10 location has the fingerprint
# documented at https://wiki.almalinux.org/release-notes/10.0.html .
# Bind the complete certificate, independently of keys enrolled in this RPM DB.
ALMA_RPM_CERTIFICATE = "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10"
ALMA_RPM_CERTIFICATE_SHA256 = "de57c3c0a2dcde88ff5b894e74335f55a0ec074815f36d472270d937c16f077b"
ALMA_TRIGGER_FILES = {
    "bash": ("/usr/bin/bash",),
    "glibc": ("/usr/sbin/ldconfig",),
    "glibc-common": (),
    "rpm-plugin-selinux": ("/usr/lib64/rpm-plugins/selinux.so",),
    "systemd": ("/usr/bin/systemctl", "/usr/lib/systemd/systemd-update-helper"),
}


def alma_trigger_inputs():
    return [ALMA_RPM_CERTIFICATE] + [path for paths in ALMA_TRIGGER_FILES.values() for path in paths]


def alma_rpm_plugin_configuration():
    import rpm

    directory = "/usr/lib64/rpm-plugins"
    names = ("audit", "dbus_announce", "fapolicyd", "fsverity", "ima", "prioreset", "selinux", "syslog", "systemd_inhibit")
    # Inspect the effective table of this librpm instance without expanding
    # administrator-defined shell or Lua expressions.
    libc = ctypes.CDLL(None, use_errno=True)
    lib = ctypes.CDLL("/usr/lib64/librpmio.so.10.0.2", use_errno=True)
    libc.open_memstream.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
    libc.open_memstream.restype = ctypes.c_void_p
    libc.fclose.argtypes = [ctypes.c_void_p]
    libc.fclose.restype = ctypes.c_int
    libc.free.argtypes = [ctypes.c_void_p]
    libc.free.restype = None
    lib.rpmDumpMacroTable.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.rpmDumpMacroTable.restype = None
    data, size = ctypes.c_void_p(), ctypes.c_size_t()
    stream = libc.open_memstream(ctypes.byref(data), ctypes.byref(size))
    if not stream:
        raise OSError(ctypes.get_errno(), "RPM macro stream unavailable")
    try:
        try:
            lib.rpmDumpMacroTable(None, stream)
        finally:
            if libc.fclose(stream) != 0:
                raise OSError(ctypes.get_errno(), "RPM macro stream incomplete")
        if not data.value or not 0 < size.value <= 2 << 20:
            raise ValueError("RPM macro table exceeds its bound")
        table = ctypes.string_at(data, size.value)
    finally:
        if data.value:
            libc.free(data)
    relevant = {}
    bases = {"__plugindir": {directory, "%{_libdir}/rpm-plugins"}, "_libdir": {"/usr/lib64", "%{_prefix}/lib64", "%{_exec_prefix}/%{_lib}"},
             "_prefix": {"/usr"}, "_exec_prefix": {"/usr", "%{_prefix}"}, "_lib": {"lib64"}}
    for line in table.splitlines():
        parsed = re.fullmatch(rb"[ \t]*-?[0-9]+[:=][ \t]+([^ \t]+)[ \t]+(.*)", line)
        if not parsed:
            continue
        name = os.fsdecode(parsed[1])
        if name.startswith("__transaction_") or name in bases:
            if name in relevant:
                raise ValueError("duplicate effective RPM plugin macro")
            relevant[name] = os.fsdecode(parsed[2]).strip()
    if set(relevant) != set(bases) | {"__transaction_" + name for name in names}:
        raise ValueError("the effective librpm plugin macro enumeration differs")
    for name, allowed in bases.items():
        if relevant[name] not in allowed:
            raise ValueError("unqualified librpm plugin path macro: " + name)
    for name in names:
        key = "__transaction_" + name
        absolute = directory + "/" + name + ".so"
        if relevant[key] not in (absolute, "%{__plugindir}/" + name + ".so") or rpm.expandMacro("%{" + key + "}") != absolute:
            raise ValueError("the effective librpm plugin path or options differ: " + name)
    st = os.lstat(directory)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_gid or st.st_mode & 0o022 or
            st.st_dev != os.stat("/").st_dev or os.listdir(directory) != ["selinux.so"]):
        raise ValueError("unexpected module in the native RPM plugin directory")


def alma_signed_trigger_headers(root, inputs):
    import rpm

    alma_rpm_plugin_configuration()
    retained = {item["path"]: item for item in inputs}
    device = os.stat("/").st_dev
    for path in alma_trigger_inputs():
        if retained[path]["identity"]["device"] != device:
            raise ValueError("the AlmaLinux trigger input is outside the stopped root filesystem")
    if retained[ALMA_RPM_CERTIFICATE]["sha256"] != ALMA_RPM_CERTIFICATE_SHA256:
        raise ValueError("the stopped system lacks the qualified AlmaLinux 10 certificate")
    fd = os.open(ALMA_RPM_CERTIFICATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        certificate = os.pread(fd, 16385, 0)
    finally:
        os.close(fd)
    if len(certificate) > 16384 or hashlib.sha256(certificate).hexdigest() != ALMA_RPM_CERTIFICATE_SHA256:
        raise ValueError("the AlmaLinux 10 certificate changed")
    vendor_keys = rpm.keyring()
    if vendor_keys.addKey(rpm.pubkey(certificate)) != 0:
        raise ValueError("librpm rejected the AlmaLinux 10 certificate")
    # headerCheck also accepts some digest-only headers. Require success with
    # the vendor key and rejection of the identical bytes with an empty ring.
    db, vendor, empty = (rpm.TransactionSet(root) for _ in range(3))
    vendor.setVSFlags(0)
    empty.setVSFlags(0)
    vendor.setKeyring(vendor_keys)
    empty.setKeyring(rpm.keyring())
    result = []
    try:
        for name, files in ALMA_TRIGGER_FILES.items():
            package, = db.dbMatch("name", name)
            raw = package.unload()
            if not (0 < len(raw) <= 8 << 20 and package["RSAHEADER"] and vendor.hdrCheck(raw) is None):
                raise ValueError("librpm did not authenticate an installed vendor header")
            try:
                empty.hdrCheck(raw)
            except rpm.error:
                pass
            else:
                raise ValueError("installed vendor header did not require a trusted signing key")

            region = package[rpm.RPMTAG_HEADERIMMUTABLE]
            digest = hashlib.sha256(bytes.fromhex("8eade80100000000") + region).hexdigest()
            if digest != package["SHA256HEADER"]:
                raise ValueError("installed vendor header digest differs from its immutable region")
            signed = rpm.hdr(region)
            # Installation may append unsigned tags to an RPM header. Detect
            # overrides of the fields used for executable or trigger selection.
            tags = ["NAME", "EPOCH", "VERSION", "RELEASE", "ARCH", "BASENAMES", "DIRNAMES", "DIRINDEXES",
                    "FILEMODES", "FILEDIGESTS", "FILEDIGESTALGO", "FILEUSERNAME", "FILEGROUPNAME"]
            tags += ["TRANSFILETRIGGER" + suffix for suffix in
                     ("NAME", "VERSION", "SCRIPTS", "SCRIPTPROG", "FLAGS", "INDEX", "SCRIPTFLAGS", "PRIORITIES")]
            if signed["NAME"] != name or any(signed[tag] != package[tag] for tag in tags):
                raise ValueError("the installed trigger or file metadata differs from the signed header")
            names = signed["FILENAMES"]
            evidence = {}
            for path in files:
                owner, = db.dbMatch("basenames", path)
                if owner["SHA256HEADER"] != digest or names.count(path) != 1:
                    raise ValueError("the installed trigger executable has an ambiguous package owner")
                index = names.index(path)
                mode = signed["FILEMODES"][index]
                image = retained[path]
                if (signed["FILEDIGESTALGO"] != 8 or signed["FILEDIGESTS"][index] != image["sha256"] or
                        not stat.S_ISREG(mode) or not mode & 0o111 or mode & 0o7022 or
                        stat.S_IMODE(mode) != image["identity"]["mode"] or
                        signed["FILEUSERNAME"][index] != "root" or signed["FILEGROUPNAME"][index] != "root" or
                        package["FILESTATES"][index] != rpm.RPMFILE_STATE_NORMAL):
                    raise ValueError("the installed trigger executable differs from its signed file record")
                evidence[path] = image["sha256"]
            result.append({"package": name, "header_sha256": digest, "files": evidence})
    finally:
        for reader in (empty, vendor, db):
            reader.closeDB()
    return result
