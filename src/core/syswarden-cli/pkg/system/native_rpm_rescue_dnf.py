"""Run the original DNF4 transaction with a mandatory last pre-transaction plugin."""

import base64
import dnf.cli.cli
import dnf.cli.main
import dnf.exceptions
import importlib.util
import json
import re
import secrets
import socket
import struct
import sys
import rpm
from libdnf import transaction as native_transaction


def native_request(channel, parent, plan, stage, selection, prior):
    if channel.type != socket.SOCK_SEQPACKET or channel.family != socket.AF_UNIX:
        raise ValueError("DNF4 authorization lacks its private packet socket")
    channel.settimeout(15)
    channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    nonce = secrets.token_hex(32)
    request = dict(schema="syswarden-dnf4-native-request/v1", execution=plan, stage=stage,
                   nonce=nonce, predecessor=prior, selection=selection)
    payload = json.dumps(request, separators=(",",":"), sort_keys=True).encode()
    if len(payload)>8192 or channel.send(payload)!=len(payload):
        raise ValueError("DNF4 request exceeded its packet bound")
    size = struct.calcsize("3i")
    raw, messages, flags, _ = channel.recvmsg(8192, socket.CMSG_SPACE(size))
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(messages)!=1 or not raw:
        raise ValueError("DNF4 coordinator response incomplete")
    level, kind, credentials = messages[0]
    if level!=socket.SOL_SOCKET or kind!=socket.SCM_CREDENTIALS or struct.unpack("3i", credentials)!=(parent, 0, 0):
        raise ValueError("DNF4 coordinator credentials differ")
    if os.getppid()!=parent or raw!=payload:
        raise ValueError("DNF4 coordinator did not acknowledge this one-use request")
    return nonce


def rescue_selection(base, state, pre_transaction):
    selection = state["selection"]
    archive = state["requests"][1]["artifact"]
    path = state["path"]
    verify_dnf4_archive_reference(4, 5, path, archive)
    if not os.statvfs(path).f_flag & os.ST_RDONLY:
        raise ValueError("the DNF4 candidate is not on its read-only mount")
    if (any(base.repos.iter_enabled()) or base.conf.install_weak_deps or not base.conf.history_record or
            not base.conf.gpgcheck or not base.conf.localpkg_gpgcheck):
        raise ValueError("the DNF4 transaction policy differs from the stopped review")
    repair = selection["rows"][0]["action"] == "reinstall"
    if repair:
        source, candidate = state["requests"]
        if (archive.get("package_name") != "syswarden-base" or
                not all(re.fullmatch(r"[a-f0-9]{64}", candidate[key]) for key in ("manifest_sha256","signature_sha256")) or
                any(source[key] != candidate[key] for key in ("artifact","version","manifest_sha256","signature_sha256"))):
            raise ValueError("stopped reinstall requires the same original signed base archive")
    rows = list(base.transaction)
    incoming, = [item for item in rows if item.action == (native_transaction.TransactionItemAction_REINSTALL if repair else native_transaction.TransactionItemAction_UPGRADE)]
    outgoing, = [item for item in rows if item.action == (native_transaction.TransactionItemAction_REINSTALLED if repair else native_transaction.TransactionItemAction_UPGRADED)]
    if len(rows) != 2 or incoming.pkg.reponame != "@commandline" or outgoing.pkg.reponame != "@System":
        raise ValueError("the DNF4 transaction does not replace exactly one installed package")
    def identity(package):
        return "\t".join((package.name, str(package.epoch or 0), package.version, package.release, package.arch))
    actual = {
        "source_archive": state["requests"][0]["artifact"]["sha256"], "candidate_archive": archive["sha256"],
        "reason": outgoing.pkg.reason,
        "rows": [{"action": "reinstall" if repair else "upgrade", "identity": identity(incoming.pkg)}, {"action": "reinstalled" if repair else "upgraded", "identity": identity(outgoing.pkg)}],
        "rpm_rows": None,
    }
    if not os.path.samestat(os.fstat(4), os.lstat(incoming.pkg.localPkg())):
        raise ValueError("the selected DNF4 path differs from the immutable archive")
    checker = rpm.TransactionSet("/")
    checker.setVSFlags(0)
    try:
        # Descriptor 6 is an independently retained authenticated source archive.
        os.lseek(6, 0, os.SEEK_SET)
        signed = checker.hdrFromFdno(6)
        installed, = checker.dbMatch(rpm.RPMDBI_PACKAGES, outgoing.pkg.rpmdbid)
        if not signed["SHA256HEADER"] or installed["SHA256HEADER"] != signed["SHA256HEADER"]:
            raise ValueError("the installed DNF4 source differs from the signed RPM header")
    finally:
        checker.closeDB()
    expected = dict(selection)
    if pre_transaction:
        actual["rpm_rows"] = dnf4_rpm_elements(base._ts.ts, 4, outgoing.pkg.rpmdbid, incoming)
    else:
        expected["rpm_rows"] = None
    if actual != expected:
        raise ValueError("the live DNF4 or librpm transaction differs from the stopped review")
    return actual


def verified_rescue_program(state):
    path = state["program"]
    if (__file__ != path or os.path.dirname(path) != os.path.dirname(state["path"]) or
            os.path.basename(path) != "frontend.py" or not os.statvfs(path).f_flag & os.ST_RDONLY):
        raise ValueError("DNF4 lost its named read-only coordinator module")
    held = os.fstat(10)
    if (not stat.S_ISREG(held.st_mode) or held.st_uid or held.st_gid or held.st_nlink != 1 or
            stat.S_IMODE(held.st_mode) != 0o400 or not 0 < held.st_size <= 1 << 20 or
            not os.path.samestat(held, os.lstat(path)) or
            hashlib.sha256(os.pread(10, held.st_size + 1, 0)).hexdigest() != state["program_sha256"]):
        raise ValueError("DNF4 coordinator module differs from its retained original")
    return path


def run_rescue_transaction(state, peer):
    if dnf.const.VERSION != "4.20.0" or rpm.__version__ != "4.19.1.1":
        raise ValueError("unsupported stopped DNF4 or RPM runtime")
    verified_rescue_program(state)
    alma_rpm_plugin_configuration()
    parent = os.getppid()
    if parent <= 1:
        raise ValueError("the stopped DNF4 coordinator disappeared")
    def require_guard(action):
        try:
            return action()
        except Exception as error:
            # DNF logs and skips ordinary Python exceptions in plugin callbacks.
            raise dnf.exceptions.Error("required stopped DNF4 guard refused: " + str(error)) from error

    def new_guard(base, cli):
        class RescueGuard(dnf.Plugin):
            name = "syswarden-stopped-transaction"
            def resolved(self):
                require_guard(lambda: cli.check_stage("resolved"))
            def pre_transaction(self):
                require_guard(lambda: cli.check_stage("pre-transaction"))
        return RescueGuard(base, cli)

    class RequiredCLI(dnf.cli.cli.Cli):
        def configure(self, args, option_parser=None):
            super().configure(args, option_parser)
            self.policy = dnf4_plugin_policy_inputs(self.base.conf)
            self.registry = tuple(self.base._plugins.plugins)
            if any(plugin.name == "syswarden-stopped-transaction" for plugin in self.registry):
                raise dnf.exceptions.Error("the required DNF4 guard name is already registered")
            self.guard = new_guard(self.base, self)
            self.base._plugins.plugins.append(self.guard)
            self.stages = []
            self.predecessor = ""
            self.recheck()
        def recheck(self):
            alma_rpm_plugin_configuration()
            if tuple(self.base._plugins.plugins) != (*self.registry, self.guard):
                raise dnf.exceptions.Error("the original DNF4 registry changed")
            roster = dnf4_stock_plugin_origins(self.base, self.policy, self, self.guard)
            database_maps = {"/usr/lib/sysimage/rpm/rpmdb.sqlite-shm": 8, "/var/lib/dnf/history.sqlite-shm": 9}
            actual = inputs(self.policy, alma_trigger_inputs(), database_maps, verified_rescue_program(state))
            known = {item["path"]: item for item in state["runtime"]}
            for item in actual:
                if known.get(item["path"]) != item:
                    raise dnf.exceptions.Error("a loaded DNF4 runtime input differs from its stopped review: " + item["path"])
            if roster != state["plugins"]:
                raise dnf.exceptions.Error("the configured DNF4 plugins differ from their stopped review")
        def check_stage(self, stage):
            expected = ("resolved", "pre-transaction")
            if len(self.stages) >= 2 or expected[len(self.stages)] != stage:
                raise ValueError("unexpected stopped DNF4 callback sequence")
            self.recheck()
            selected = rescue_selection(self.base, state, stage == "pre-transaction")
            self.predecessor = native_request(peer, parent, state["execution"], stage, selected, self.predecessor)
            self.recheck()
            if rescue_selection(self.base, state, stage == "pre-transaction") != selected:
                raise ValueError("the original DNF4 transaction changed during authorization")
            self.stages.append(stage)
        def run(self):
            self.recheck()
            return super().run()

    argv = ["-y", "--disablerepo=*", "--setopt=install_weak_deps=False", "--setopt=localpkg_gpgcheck=True",
            "--setopt=gpgcheck=True", "--setopt=history_record=True", "--setopt=rpmverbosity=debug", "reinstall" if state["selection"]["rows"][0]["action"] == "reinstall" else "upgrade", state["path"]]
    return dnf.cli.main.main(argv, cli_class=RequiredCLI)
