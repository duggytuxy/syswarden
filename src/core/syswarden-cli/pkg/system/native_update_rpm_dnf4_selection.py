"""Resolve a cooperative RPM base upgrade inside the confined DNF4 snapshot."""

import fcntl
import hashlib
import os
import stat


def dnf4_plugin_policy_inputs(conf):
    """Inventory configured discovery inputs without importing administrator code."""
    sources, watches = set(), set()
    paths = [(path, ".py") for path in conf.pluginpath] + [(path, ".conf") for path in conf.pluginconfpath]
    if len(paths) > 32:
        raise ValueError("DNF4 plugin directory inventory exceeds its bound")
    for path, suffix in paths:
        if (os.path.normpath(path) != path or
                not (path.startswith("/usr/") or path.startswith("/etc/dnf/") or path == "/etc/dnf")):
            raise ValueError("DNF4 plugin directory is outside the protected runtime")
        # A missing optional directory is observable through its existing parent.
        parent = "/"
        for part in path.split("/")[1:]:
            directory = os.path.join(parent, part)
            try:
                info = os.lstat(directory)
            except FileNotFoundError:
                watches.add(parent)
                break
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_gid or info.st_mode & 0o022):
                raise ValueError("DNF4 plugin directory lacks protected ownership")
            parent = directory
        else:
            watches.add(path)
            with os.scandir(path) as entries:
                for index, entry in enumerate(entries):
                    if index >= 1024:
                        raise ValueError("DNF4 plugin discovery exceeds its bound")
                    if entry.name.startswith(".") or not entry.name.endswith(suffix):
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        raise ValueError("DNF4 plugin discovery contains an indirect entry")
                    sources.add(entry.path)
    # Directory order influences discovery. File bytes and identities are checked
    # by the same runtime verifier as the original interpreter and DNF libraries.
    return (bool(conf.plugins), bool(conf.history_record), paths, sorted(watches), sorted(sources))


def verify_dnf4_archive_reference(candidate_fd, reference_fd, path, artifact):
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
    if fcntl.fcntl(reference_fd, fcntl.F_GET_SEALS) & seals != seals:
        raise ValueError("DNF4 archive reference lacks immutable seals")
    named, reference = os.fstat(candidate_fd), os.fstat(reference_fd)
    if (not stat.S_ISREG(named.st_mode) or not stat.S_ISREG(reference.st_mode) or
            not os.path.samestat(named, os.lstat(path)) or os.path.samestat(named, reference) or
            not 0 < named.st_size == reference.st_size == artifact["size"] <= 64 << 20):
        raise ValueError("DNF4 archive representations differ in custody or size")
    digest = hashlib.sha256()
    offset = 0
    while offset < reference.st_size:
        count = min(262144, reference.st_size - offset)
        block = os.pread(reference_fd, count, offset)
        if len(block) != count or block != os.pread(candidate_fd, count, offset):
            raise ValueError("DNF4 archive differs from the immutable reference")
        digest.update(block)
        offset += count
    if digest.hexdigest() != artifact["sha256"]:
        raise ValueError("DNF4 archive reference differs from signed release")


def dnf4_rpm_elements(rpm_set, candidate_fd, original_dbid, candidate_key):
    import rpm

    selected = {}
    for element in rpm_set:
        kind = element.Type()
        if kind in selected:
            raise ValueError("librpm returned duplicate transaction actions")
        if kind == rpm.TR_ADDED:
            # DNF may present another Python wrapper for the same libdnf item.
            key = element.Key()
            if key is None or key != candidate_key or element.DBOffset() != 0:
                raise ValueError("librpm incoming archive lost its selected transaction key")
            if not os.path.samestat(os.fstat(candidate_fd), os.lstat(key.pkg.localPkg())):
                raise ValueError("librpm incoming archive differs from the retained candidate")
            action = "add"
        elif kind == rpm.TR_REMOVED and original_dbid > 0 and element.DBOffset() == original_dbid:
            action = "remove"
        else:
            raise ValueError("librpm selected an additional action or a different installed record")
        identity = "\t".join((element.N(), str(element.E() or 0), element.V(), element.R(), element.A()))
        selected[kind] = {"action": action, "identity": identity}
    if set(selected) != {rpm.TR_ADDED, rpm.TR_REMOVED}:
        raise ValueError("librpm requires exactly one incoming and one outgoing package")
    return [selected[rpm.TR_ADDED], selected[rpm.TR_REMOVED]]


def resolve_dnf4_base_upgrade(base, candidate_fd, reference_fd, path, requests, rpm_set, headers):
    import rpm
    from libdnf import transaction

    source, target = requests
    name = source["artifact"].get("package_name")
    if name not in ("syswarden-base", "syswarden"):
        raise ValueError("DNF4 requires an explicit product package identity")
    if (source["role"], target["role"]) != ("source", "candidate") or any(
        item["artifact"].get("package_name") != name for item in requests
    ):
        raise ValueError("DNF4 requires both authenticated cooperative package roles")
    if any(base.repos.iter_enabled()) or base.conf.plugins or base.conf.install_weak_deps or not base.conf.cacheonly:
        raise ValueError("DNF4 preflight requires an isolated offline solver")

    installed = list(base.sack.query().installed().filter(name=name))
    if len(installed) != 1 or installed[0].reponame != "@System":
        raise ValueError("DNF4 requires one installed product source")
    candidates = base.add_remote_rpms([path])
    if len(candidates) != 1 or candidates[0].reponame != "@commandline":
        raise ValueError("DNF4 requires the local product candidate")

    def identity(package):
        return "\t".join((package.name, str(package.epoch or 0), package.version, package.release, package.arch))

    original, candidate = installed[0], candidates[0]
    for package, record in ((original, source), (candidate, target)):
        version = record["version"].removeprefix("v")
        if identity(package) != "\t".join((name, "0", version, "1", "x86_64")):
            raise ValueError("DNF4 package identity differs from its release")
    if not os.path.samestat(os.fstat(candidate_fd), os.lstat(candidate.localPkg())):
        raise ValueError("DNF4 candidate differs from the verified file")

    verify_dnf4_archive_reference(candidate_fd, reference_fd, path, target["artifact"])
    repair = source["version"] == target["version"]
    if repair:
        if name != "syswarden-base" or any(source[key] != target[key] for key in ("artifact","manifest_sha256","signature_sha256")):
            raise ValueError("RPM reinstall requires the exact original signed base archive")
        base.package_reinstall(candidate)
    else:
        base.package_upgrade(candidate)
    if not base.resolve(allow_erasing=False):
        raise ValueError("DNF4 did not resolve a package upgrade")
    expected = {
        transaction.TransactionItemAction_UPGRADE: (candidate, "upgrade"),
        transaction.TransactionItemAction_UPGRADED: (original, "upgraded"),
    }
    if repair:
        expected = {
            transaction.TransactionItemAction_REINSTALL: (candidate, "reinstall"),
            transaction.TransactionItemAction_REINSTALLED: (original, "reinstalled"),
        }
    selected = {}
    candidate_key = None
    for item in base.transaction:
        if item.action not in expected or item.action in selected:
            raise ValueError("DNF4 selected an additional or duplicate action")
        package, action = expected[item.action]
        if item.pkg != package or item.pkg.reponame != package.reponame:
            raise ValueError("DNF4 selected a different package or repository")
        if action in ("upgrade","reinstall"):
            if not os.path.samestat(os.fstat(candidate_fd), os.lstat(item.pkg.localPkg())):
                raise ValueError("DNF4 resolved a different candidate file")
            candidate_key = item
        selected[item.action] = {"action": action, "identity": identity(item.pkg)}
    if len(selected) != len(expected):
        raise ValueError("DNF4 selection omitted a required action")
    # Assemble librpm's in-memory view with the already verified file header.
    # DNF's generic file-header reader uses the default root and reduced checks.
    # An installed offset belongs only to the retained database for this query.
    installed_headers = list(rpm_set.dbMatch(rpm.RPMDBI_PACKAGES, original.rpmdbid))
    source_header_digest = headers[0][rpm.RPMTAG_SHA256HEADER]
    if (not isinstance(source_header_digest, str) or len(source_header_digest) != 64 or
            len(installed_headers) != 1 or installed_headers[0][rpm.RPMTAG_SHA256HEADER] != source_header_digest):
        raise ValueError("DNF4 installed record differs from the authenticated source header")
    if repair:
        if headers[1][rpm.RPMTAG_SHA256HEADER] != source_header_digest:
            raise ValueError("RPM reinstall archive differs from the original installed header")
        rpm_set.addReinstall(headers[1], candidate_key)
    else:
        rpm_set.addInstall(headers[1], candidate_key, "u")
    rpm_set.addErase(original.rpmdbid)
    rpm_rows = dnf4_rpm_elements(rpm_set, candidate_fd, original.rpmdbid, candidate_key)
    if [row["identity"] for row in rpm_rows] != [identity(candidate), identity(original)]:
        raise ValueError("librpm package actions differ from the DNF4 resolution")
    verify_dnf4_archive_reference(candidate_fd, reference_fd, candidate.localPkg(), target["artifact"])
    return {
        "rpm_rows": rpm_rows,
        "source_archive": source["artifact"]["sha256"],
        "candidate_archive": target["artifact"]["sha256"],
        "reason": original.reason,
        "rows": [selected[action] for action in expected],
    }


def dnf4_stock_plugin_origins(base, policy, cli, terminal=None):
    """Bind the initialized DNF registry and decorated commands to discovery inputs."""
    import dnf
    import inspect

    if not base.conf.plugins or not base.conf.history_record or not policy[0] or not policy[1]:
        raise ValueError("the stopped DNF4 registry requires enabled plugins and recorded history")
    if cli.base is not base:
        raise ValueError("the DNF4 command registry belongs to another base")
    registry = base._plugins
    stock = tuple(registry.plugins)
    if terminal is not None:
        if not stock or stock[-1] is not terminal:
            raise ValueError("the DNF4 transaction guard is not the final registered hook")
        stock = stock[:-1]
    if len(stock) > 128 or tuple(registry.plugin_cls) != tuple(map(type, stock)):
        raise ValueError("the configured DNF4 plugin registry is incomplete")
    plugin_base = inspect.getfile(dnf.Plugin)
    records, names = [], set()
    for plugin in stock:
        klass = type(plugin)
        module = inspect.getfile(klass)
        origin = module
        if module not in policy[4]:
            # DNF's register_command decorator creates a class in dnf.plugin.
            # Bind its closed-over command, its reverse link and its real module.
            if module != plugin_base or "__init__" not in klass.__dict__:
                raise ValueError("configured DNF4 plugin is outside its discovery roots")
            captured = inspect.getclosurevars(klass.__dict__["__init__"]).nonlocals
            if set(captured) != {"command_class"}:
                raise ValueError("configured DNF4 command lacks its registered class")
            command = captured["command_class"]
            if (command._plugin is not klass or command.aliases[0] != plugin.name or
                    any(cli.cli_commands.get(alias) is not command for alias in command.aliases)):
                raise ValueError("configured DNF4 command has a different plugin owner")
            origin = inspect.getfile(command)
        if origin not in policy[4] or not origin.endswith(".py") or plugin.name in names:
            raise ValueError("configured DNF4 plugin has an ambiguous source")
        names.add(plugin.name)
        records.append({"name": plugin.name, "implementation": module, "origin": origin})
    return records
