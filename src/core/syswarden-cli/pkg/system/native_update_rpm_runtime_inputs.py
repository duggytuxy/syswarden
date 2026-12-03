def bytecode_family(name):
    if not name.startswith(("/usr/lib/python3.12/", "/usr/lib64/python3.12/")) or os.path.basename(os.path.dirname(name)) != "__pycache__":
        return None
    plugin_dir = os.path.dirname(os.path.dirname(name)) in ("/usr/lib/python3.12/site-packages/dnf-plugins", "/usr/lib64/python3.12/site-packages/dnf-plugins")
    chars = r"[A-Za-z_0-9-]" if plugin_dir else r"[A-Za-z_0-9]"
    matched = re.fullmatch(r"([A-Za-z_]" + chars + r"{0,127})\.cpython-312(?:\.opt-[12])?\.pyc", os.path.basename(name))
    if not matched:
        return None
    parent = os.path.dirname(name)
    return (parent + "/" + matched[1] + ".cpython-312", os.path.dirname(parent) + "/" + matched[1] + ".py")

def validate_bytecode_source(path, fd, source):
    header = os.pread(fd, 16, 0)
    if len(header) != 16 or header[:4] != importlib.util.MAGIC_NUMBER:
        raise RuntimeError("native bytecode cache version differs: " + path)
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        original = os.fstat(source_fd)
        if not stat.S_ISREG(original.st_mode) or original.st_uid or original.st_gid or original.st_nlink != 1 or stat.S_IMODE(original.st_mode) & 0o022 or original.st_size > 67108864:
            raise RuntimeError("native bytecode source is unprotected: " + source)
        flags = struct.unpack("<I", header[4:8])[0]
        if flags == 0:
            stamp, size = struct.unpack("<II", header[8:16])
            if stamp != int(original.st_mtime) & 0xffffffff or size != original.st_size & 0xffffffff:
                raise RuntimeError("native bytecode source timestamp differs: " + path)
        elif flags in (1, 3):
            wire = bytearray()
            while True:
                chunk = os.read(source_fd, 262144)
                if not chunk: break
                wire.extend(chunk)
                if len(wire) > 67108864: raise RuntimeError("native bytecode source exceeds bound")
            if importlib.util.source_hash(bytes(wire)) != header[8:16]:
                raise RuntimeError("native bytecode source hash differs: " + path)
        else:
            raise RuntimeError("native bytecode flags are unsupported: " + path)
        final = os.fstat(source_fd)
        if (original.st_dev,original.st_ino,original.st_size,original.st_mtime_ns,original.st_ctime_ns,original.st_nlink) != (final.st_dev,final.st_ino,final.st_size,final.st_mtime_ns,final.st_ctime_ns,final.st_nlink):
            raise RuntimeError("native bytecode source changed: " + source)
    finally:
        os.close(source_fd)

def verified_sqlite_mapping(parts, retained):
    # These are data pages managed by the actual DNF and RPM SQLite clients.
    # A retained descriptor and the kernel map must name the same original inode.
    start, end = [int(value, 16) for value in parts[0].split("-")]
    offset = int(parts[2], 16)
    major, minor = [int(value, 16) for value in parts[3].split(":")]
    held = os.fstat(retained)
    named = os.lstat(parts[5])
    if (parts[1] != "rw-s" or not stat.S_ISREG(held.st_mode) or held.st_uid or held.st_gid or
            held.st_mode & 0o022 or held.st_nlink != 1 or not os.path.samestat(held, named) or
            (os.makedev(major, minor), int(parts[4])) != (held.st_dev, held.st_ino) or
            start >= end or offset < 0 or offset + end - start > held.st_size):
        raise ValueError("the live SQLite shared mapping differs from the original protected sidecar")


def inputs(plugin_policy, additional=(), database_maps=None, coordinator_program=None):
    names = {"/etc/dnf/dnf.conf", "/etc/ld.so.cache", os.path.realpath(sys.executable)}
    names.update(additional)
    if plugin_policy is not None:
        names.update(plugin_policy[4])
    for module in list(sys.modules.values()):
        value = getattr(module, "__file__", None)
        if value:
            if coordinator_program is not None and module is sys.modules["__main__"]:
                if value != coordinator_program:
                    raise ValueError("the DNF4 main module differs from its original immutable program")
            else:
                names.add(os.path.realpath(value))
        cached = getattr(module, "__cached__", None)
        if cached and os.path.exists(cached):
            names.add(os.path.realpath(cached))
    if database_maps and names.intersection(database_maps):
        raise ValueError("a runtime module names SQLite data as executable code")
    with open("/proc/self/maps", encoding="ascii") as f:
        for line in f:
            parts = line.rstrip("\n").split(None, 5)
            if len(parts) == 6 and parts[5].startswith("/"):
                if database_maps and parts[5] in database_maps:
                    verified_sqlite_mapping(parts, database_maps[parts[5]])
                else:
                    names.add(os.path.realpath(parts[5]))
    for base in ("/usr/lib/rpm", "/etc/rpm", "/etc/dnf"):
        if not os.path.exists(base):
            continue
        for directory, dirs, files in os.walk(base, followlinks=False):
            for name in dirs:
                if os.path.islink(os.path.join(directory, name)):
                    raise RuntimeError("native query input directory is linked")
            for name in files:
                exact = os.path.join(directory, name)
                if os.path.islink(exact):
                    raise RuntimeError("native query configuration file is linked")
                names.add(exact)
            if len(names) > 1024:
                raise RuntimeError("native query input inventory exceeds bound")
    # Account for every vendor hardlink, only within the exact three CPython
    # optimization variants of one protected source. Never permit hidden aliases.
    for name in list(names):
        linked = os.lstat(name)
        if linked.st_nlink == 1: continue
        family = bytecode_family(name)
        if not family or not 2 <= linked.st_nlink <= 3:
            raise RuntimeError("native runtime hardlink is unsupported: " + name)
        aliases = []
        for suffix in (".pyc", ".opt-1.pyc", ".opt-2.pyc"):
            candidate = family[0] + suffix
            try: other = os.lstat(candidate)
            except FileNotFoundError: continue
            if (other.st_dev,other.st_ino) == (linked.st_dev,linked.st_ino): aliases.append(candidate)
        if len(aliases) != linked.st_nlink:
            raise RuntimeError("native bytecode has unaccounted aliases: " + name)
        names.update(aliases)
        names.add(family[1])
    if len(names) > 1024:
        raise RuntimeError("native query input inventory exceeds bound")
    result = []
    total = 0
    for path in sorted(names):
        if not (path.startswith("/usr/") or path.startswith("/etc/rpm/") or path.startswith("/etc/dnf/") or path in ("/etc/ld.so.cache", ALMA_RPM_CERTIFICATE)):
            raise RuntimeError("native query loaded an unqualified input: " + path)
        parent = os.path.dirname(path)
        while parent != "/":
            s = os.lstat(parent)
            if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_gid or stat.S_IMODE(s.st_mode) & 0o022:
                raise RuntimeError("native query input parent is unprotected")
            parent = os.path.dirname(parent)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            s = os.fstat(fd)
            family = bytecode_family(path)
            maximum_links = 3 if family else 1
            if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_gid or not 1 <= s.st_nlink <= maximum_links or stat.S_IMODE(s.st_mode) & 0o022 or s.st_size > 67108864:
                raise RuntimeError("native query input is unprotected: " + path + " mode=" + oct(s.st_mode) + " links=" + str(s.st_nlink))
            if s.st_nlink > 1:
                validate_bytecode_source(path, fd, family[1])
            total += s.st_size
            if total > 134217728:
                raise RuntimeError("native query inputs exceed byte bound")
            digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, 262144)
                if not chunk:
                    break
                digest.update(chunk)
            after = os.fstat(fd)
            if (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink) != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns,after.st_nlink):
                raise RuntimeError("native query input changed while retained")
            result.append({"path":path,"sha256":digest.hexdigest(),"identity":{"device":s.st_dev,"inode":s.st_ino,"links":s.st_nlink,"size":s.st_size,"mode":stat.S_IMODE(s.st_mode),"uid":s.st_uid,"gid":s.st_gid,"modified":s.st_mtime_ns,"changed":s.st_ctime_ns}})
        finally:
            os.close(fd)
    return result
