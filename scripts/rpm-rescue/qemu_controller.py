"""Single-writer Linux QEMU controller for a flat local ext4 system image."""

import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def qualify_local_storage(path, fd):
    mount = subprocess.check_output(
        ["/usr/bin/findmnt", "--json", "--nofsroot", "-T", path, "-o", "FSTYPE,SOURCE"],
        text=True,
    )
    volume, = json.loads(mount)["filesystems"]
    kind = volume["fstype"]
    device = Path(volume["source"])
    require(kind in ("ext4", "xfs", "btrfs") and device.is_absolute(), "unqualified host filesystem")
    block = device.stat()
    require(stat.S_ISBLK(block.st_mode), "the local filesystem has no block device")
    number = f"{os.major(block.st_rdev)}:{os.minor(block.st_rdev)}"
    node = (Path("/sys/dev/block") / number).resolve(strict=True)
    require(node.is_relative_to("/sys/devices") and (node / "dev").read_text().strip() == number,
            "the host block device differs from sysfs")
    if kind == "btrfs":
        fsinfo = bytearray(1024)
        fcntl.ioctl(fd, 0x8400941F, fsinfo, True)  # BTRFS_IOC_FS_INFO
        devices = Path("/sys/fs/btrfs") / str(uuid.UUID(bytes=bytes(fsinfo[16:32]))) / "devices"
        members = list(devices.iterdir())
        require(struct.unpack_from("=Q", fsinfo, 8)[0] == 1 and len(members) == 1 and
                members[0].resolve(strict=True) == node, "the image is outside a single-device btrfs filesystem")
    else:
        require(os.fstat(fd).st_dev == block.st_rdev, "the image is outside the identified local filesystem")
    while (node / "dm/uuid").exists():
        slaves = list((node / "slaves").iterdir())
        require((node / "dm/uuid").read_text().startswith(("CRYPT-LUKS1-", "CRYPT-LUKS2-")) and len(slaves) == 1,
                "the local block-device mapping is outside the single-writer profile")
        node = slaves[0].resolve(strict=True)
    if (node / "partition").is_file():
        node = node.parent
    require(not list((node / "slaves").iterdir()) and (node / "removable").read_text().strip() == "0",
            "the storage device is removable or has unidentified members")
    local = [p for p in (node, *node.parents) if p.name.startswith("nvme") and (p / "transport").is_file()]
    require(len(local) == 1 and (local[0] / "transport").read_text().strip() == "pcie" and
            any(c.startswith("pci") for c in node.parts), "the storage device is outside the local PCIe NVMe profile")


def raw_root_digest(fd):
    sb = os.pread(fd, 1024, 1024)
    require(len(sb) == 1024 and struct.unpack_from("<H", sb, 56)[0] == 0xEF53, "a standalone ext4 volume is required")
    lo, high = struct.unpack_from("<I", sb, 4)[0], struct.unpack_from("<I", sb, 0x150)[0]
    shift, flags = struct.unpack_from("<I", sb, 24)[0], struct.unpack_from("<I", sb, 0x60)[0]
    require(shift <= 6 and (high == 0 or flags & 0x80) and
            (lo + (high << 32)) * (1024 << shift) == os.fstat(fd).st_size, "the ext4 image has an unexpected extent")
    identifier = sb[0x68:0x78]
    require(identifier not in (bytes(16), bytes([255]) * 16), "the ext4 volume has no usable UUID")
    return hashlib.sha256(b"syswarden-rpm-rescue-filesystem/v1\n" + identifier.hex().encode()).hexdigest()


class SessionSigner:
    """Hold the ephemeral signing key in a sealed anonymous file."""

    def __init__(self):
        fd = os.memfd_create("rpm-rescue-controller", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        self.key = os.fdopen(fd, "w+b", buffering=0)
        try:
            subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "Ed25519", "-outform", "DER"],
                           stdin=subprocess.DEVNULL, stdout=self.key, check=True)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            der = self.openssl("pkey", "-inform", "DER", "-in", self.keypath, "-pubout", "-outform", "DER")
            require(len(der) == 44 and der[:12].hex() == "302a300506032b6570032100", "the controller key is not Ed25519")
            self.public = der[12:]
        except BaseException:
            self.key.close()
            raise

    @property
    def keypath(self):
        return f"/proc/self/fd/{self.key.fileno()}"

    def openssl(self, *args, data=None):
        command = ["/usr/bin/openssl", *args]
        descriptors = [self.key.fileno()]
        if data is not None:
            descriptors.append(data.fileno())
            command += ["-in", f"/proc/self/fd/{data.fileno()}"]
        return subprocess.check_output(command, stdin=subprocess.DEVNULL, pass_fds=descriptors, timeout=3)

    def reply(self, request):
        with tempfile.TemporaryFile() as data:
            data.write(request)
            data.seek(0)
            signature = self.openssl("pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", self.keypath, data=data)
        require(len(signature) == 64, "invalid controller proof")
        return (self.public.hex() + " " + signature.hex() + "\n").encode()


class LocalQemuController:
    """Hold one disk description continuously across the three QEMU children."""

    def __init__(self, path):
        self.path = Path(path).absolute()
        self.image = None
        self.signer = None
        self.active = None
        self.handle = None
        self.broken = False
        self.boots = []
        self.native = None
        self.approved = None
        self.execution = None
        self.stages = []
        self.return_binding = None
        self.seen_nonces = set()

    def __enter__(self):
        fd = os.open(self.path, os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC)
        self.image = os.fdopen(fd, "r+b", buffering=0)
        self.old_signal = signal.getsignal(signal.SIGIO)
        try:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1 and
                    stat.S_IMODE(st.st_mode) == 0o600 and os.path.samestat(st, self.path.lstat()),
                    "the target image must be a private regular file owned by the controller")
            qualify_local_storage(self.path, fd)
            self.filesystem = raw_root_digest(fd)
            require(int(Path("/proc/sys/fs/lease-break-time").read_text()) >= 15, "kernel lease-break timeout is too short")
            signal.signal(signal.SIGIO, lambda *_: None)
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            probe = """import errno,os,sys
try: os.close(os.open(sys.argv[1], os.O_RDWR | os.O_NONBLOCK))
except OSError as e: sys.exit(0 if e.errno == errno.EWOULDBLOCK else 3)
sys.exit(2)
"""
            result = subprocess.run([sys.executable, "-I", "-c", probe, self.path], timeout=4, check=False)
            require(result.returncode == 0 and fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_UNLCK,
                    "an independent writer failed to establish a conflicting kernel lease break")
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
            signal.signal(signal.SIGIO, self._break)
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            self.check()
            self.signer = SessionSigner()
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def _break(self, *_):
        self.broken = True
        self._stop_child()

    def _stop_child(self):
        if self.handle is not None:
            try:
                signal.pidfd_send_signal(self.handle, signal.SIGKILL)
            except ProcessLookupError:
                pass
        elif self.active is not None:
            self.active.kill()

    def check(self):
        fd = self.image.fileno()
        require(not self.broken and fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK and
                os.path.samestat(os.fstat(fd), self.path.lstat()), "the controller lost its exclusive disk description")

    def __exit__(self, *_):
        try:
            self._stop_child()
            if self.active is not None:
                self.active.wait()
        finally:
            if self.handle is not None:
                os.close(self.handle)
            if self.signer is not None:
                self.signer.key.close()
            if self.image is not None:
                self.image.close()
            signal.signal(signal.SIGIO, self.old_signal)

    def request(self, raw, boot):
        require(raw.endswith(b"\n") and len(raw) <= 1024, "incomplete guest request")
        fields = raw[:-1].decode("ascii").split(":")
        require(all(re.fullmatch("[0-9a-f]{64}", s) for s in fields[2:]), "invalid guest request digest")
        repair = ((len(fields) == 13 and fields[0] == "syswarden-local-rpm-repair-return/v1") or
                  (len(fields) == 10 and fields[0] == "syswarden-local-rpm-repair-session/v1"))
        bound = (len(fields) == 12 and fields[0] == "syswarden-local-rpm-rescue-return/v1") or (repair and len(fields) == 13)
        require(bound or repair or (len(fields) == 9 and fields[0] == "syswarden-local-rpm-rescue-session/v1"),
                "unknown guest request")
        _, step, machine, fs, boot_id, source, candidate, approval = fields[:8]
        nonce = fields[-1]
        if bound:
            require((boot, step) in (("rescue", "pending"), ("return", "return")), "unexpected bound return stage")
            if boot == "return":
                require(self.return_binding == fields[8:11], "cold receipt differs from the stopped transaction")
        allowed = {"ordinary": {"ordinary"}, "rescue": {"verify", "apply", "pulse", "resolved", "pre-transaction",
                   "pre-install", "post-install", "pre-remove", "post-remove", "pending"}, "return": {"return", "ordinary"}}
        require(step in allowed[boot] and fs == self.filesystem and (source == candidate) == repair and
                nonce not in self.seen_nonces and len(self.seen_nonces) < 128, "the guest request differs from the leased target")
        binding = (machine, fs, source, candidate, fields[-2]) if repair else (machine, fs, source, candidate)
        if self.native is None:
            require(boot == "ordinary" and approval == "0" * 64, "the ordinary boot is missing")
            self.native = binding
        require(binding == self.native and (self.boots[-1][1] in (None, boot_id)), "the guest bindings changed")
        if self.boots[-1][1] is None:
            require(all(other != boot_id for _, other in self.boots[:-1]), "the two reboot boundaries were not observed")
            self.boots[-1][1] = boot_id
        if boot == "rescue":
            require(approval != "0" * 64, "the rescue boot omitted its approved scope")
            if step == "verify":
                if self.approved is None:
                    self.approved = approval
                require(self.approved == approval, "the ordinary approval changed")
                require(not self.stages, "verification is closed after transaction dispatch")
            else:
                required = ("apply", "resolved", "pre-transaction", "pre-install", "post-install",
                            "pre-remove", "post-remove", "pending")
                require(self.approved is not None, "the stopped verification is absent")
                if step == "apply":
                    require(self.execution is None and approval != self.approved,
                            "apply requires a separate stopped-scope approval")
                    self.execution = approval
                require(approval == self.execution, "the selected execution approval changed")
                if step == "pulse":
                    require(self.stages and self.stages[-1] != "pending", "no active transaction for a heartbeat")
                else:
                    require(len(self.stages) < len(required) and step == required[len(self.stages)],
                            "unexpected stopped transaction phase")
                    self.stages.append(step)
        if boot == "return" and self.execution is not None:
            require(self.stages[-1:] == ["pending"] and step == "return" and approval == self.execution,
                    "the cold return lacks the sealed stopped transaction")
        if bound and boot == "rescue":
            self.return_binding = fields[8:11]
        self.seen_nonces.add(nonce)
        self.check()
        return self.signer.reply(raw)

    def boot(self, stage, command, output, timeout=420, writable_rescue=False):
        """Start one original QEMU child and supervise both connected sockets."""
        expected = ("ordinary", "rescue", "return")
        require(len(self.boots) < 3 and expected[len(self.boots)] == stage and self.active is None,
                "unexpected QEMU boot order")
        require(threading.active_count() == 1, "QEMU launch requires a single-threaded supervisor")
        require(command and Path(command[0]).is_absolute(), "an absolute local QEMU executable is required")
        prohibited = {"-daemonize", "-S", "-qmp", "-add-fd", "-blockdev", "-incoming", "-chardev", "-readconfig"}
        require(not prohibited.intersection(command), "the QEMU command overrides controller-owned channels or storage")
        self.boots.append([stage, None])
        self.check()
        with tempfile.TemporaryDirectory(prefix="rpm-rescue-") as work, socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as monitor:
            control_path, qmp_path = Path(work) / "control", Path(work) / "qmp"
            for sock, path in ((server, control_path), (monitor, qmp_path)):
                sock.bind(str(path))
                sock.listen(1)
                sock.settimeout(8)
            fd = self.image.fileno()
            readonly = stage == "rescue" and not writable_rescue
            slot = "7" if stage == "rescue" else "5"
            args = [*command, "-S", "-qmp", "unix:" + str(qmp_path),
                    "-add-fd", f"fd={fd},set=17,opaque=syswarden-local-rpm-rescue",
                    "-blockdev", "driver=file,node-name=storage,filename=/dev/fdset/17,locking=on,read-only=off",
                    "-blockdev", "driver=raw,node-name=target,file=storage,read-only=" + ("on" if readonly else "off"),
                    "-device", "virtio-blk-pci,drive=target,addr=" + slot,
                    "-chardev", "socket,id=control,path=" + str(control_path),
                    "-device", "virtio-serial-pci,id=rescuebus,addr=8",
                    "-device", "virtserialport,chardev=control,bus=rescuebus.0,name=org.syswarden.rpm-rescue.1"]
            parent = os.getpid()
            libc = ctypes.CDLL(None, use_errno=True)

            def parent_death():
                if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
                    os._exit(125)

            self.active = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                           pass_fds=(fd,), preexec_fn=parent_death)
            try:
                self.handle = os.pidfd_open(self.active.pid)
                with self._accept(monitor) as qmp, self._accept(server) as channel, qmp.makefile("rb") as reader:
                    qmp.settimeout(5)
                    greeting = json.loads(reader.readline(8192))
                    require("QMP" in greeting, "QEMU monitor greeting is absent")

                    def execute(name):
                        qmp.sendall((json.dumps({"execute": name, "id": name}) + "\n").encode())
                        while True:
                            line = reader.readline(2 << 20)
                            require(line and len(line) < 2 << 20, "incomplete QEMU monitor response")
                            message = json.loads(line)
                            if message.get("id") == name:
                                require("return" in message, "QEMU rejected " + name)
                                return message["return"]

                    execute("qmp_capabilities")
                    selected = [s for s in execute("query-fdsets") if s["fdset-id"] == 17]
                    require(len(selected) == 1 and len(selected[0]["fds"]) == 1 and
                            selected[0]["fds"][0].get("opaque") == "syswarden-local-rpm-rescue",
                            "QEMU did not retain the controller's single disk description")
                    graph = {n["node-name"]: n for n in execute("query-named-block-nodes") if "node-name" in n}
                    target = graph.get("target", {})
                    storage = graph.get("storage", {})
                    require(target.get("drv") == "raw" and target.get("ro") is readonly and
                            target.get("file") == "/dev/fdset/17" and
                            "backing_file" not in target and storage.get("drv") == "file" and
                            storage.get("file") == "/dev/fdset/17", "QEMU block graph differs from the leased flat image")
                    self.check()
                    execute("cont")
                    self._serve(stage, channel, qmp, timeout)
                rc = self.active.wait(timeout=5)
                require(rc == 0 and self.boots[-1][1] is not None, "guest did not finish its original controlled boot")
            finally:
                self._stop_child()
                self.active.wait()
                self.active = None
                if self.handle is not None:
                    os.close(self.handle)
                    self.handle = None
        self.check()

    def _accept(self, server):
        conn, _ = server.accept()
        pid, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if pid != self.active.pid or uid != os.geteuid():
            conn.close()
            raise RuntimeError("QEMU channel belongs to another process")
        return conn

    def _serve(self, stage, channel, qmp, timeout):
        poll = select.poll()
        poll.register(self.handle, select.POLLIN)
        poll.register(channel, select.POLLIN)
        poll.register(qmp, select.POLLHUP | select.POLLERR)
        deadline = time.monotonic() + timeout
        last = None
        buf = bytearray()
        while self.active.poll() is None:
            self.check()
            now = time.monotonic()
            require(now < deadline and (last is None or now - last < 10), "the guest lost its active controller session")
            for fd, state in poll.poll(100):
                if fd == self.handle:
                    return
                if state & (select.POLLERR | select.POLLHUP) or fd != channel.fileno():
                    # QEMU can close its transport immediately before exiting.
                    # Kill any surviving child before the leased file may close.
                    try:
                        self.active.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        self._stop_child()
                    return
                chunk = channel.recv(1024)
                require(bool(chunk), "the controller connection was lost")
                buf.extend(chunk)
                require(len(buf) <= 1024, "controller input exceeded its bound")
                if b"\n" in buf:
                    request, rest = bytes(buf).split(b"\n", 1)
                    require(not rest, "overlapping controller challenges")
                    buf.clear()
                    response = self.request(request + b"\n", stage)
                    step = request.split(b":", 2)[1]
                    if step == b"apply" or last is not None:
                        last = now
                    if step == b"pending":
                        last = None
                    channel.sendall(response)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Supervise three local QEMU boots of a stopped RPM target")
    parser.add_argument("--image", required=True, type=Path, help="private flat ext4 image on local single-writer storage")
    parser.add_argument("--launch-spec", required=True, type=Path, help="protected JSON containing the three QEMU launch commands")
    parser.add_argument("--original-vm-stopped", required=True, action="store_true", help="attest that the original VM is stopped")
    parser.add_argument("--writable-rescue", action="store_true", help="attach the stopped target with write access during rescue")
    args = parser.parse_args()
    fd = os.open(args.launch_spec, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        mode = os.fstat(fd)
        require(stat.S_ISREG(mode.st_mode) and mode.st_uid == os.geteuid() and stat.S_IMODE(mode.st_mode) == 0o600 and
                mode.st_nlink == 1 and mode.st_size <= 65536, "the QEMU launch specification is unprotected")
        spec = json.loads(stream.read(65537))
    require(isinstance(spec, dict) and set(spec) == {"ordinary", "rescue", "return"}, "three boot commands are required")
    with LocalQemuController(args.image) as controller:
        print("Controller session SHA-256 " + hashlib.sha256(controller.signer.public).hexdigest(), flush=True)
        for stage in ("ordinary", "rescue", "return"):
            job = spec[stage]
            require(set(job) == {"command", "console"} and isinstance(job["command"], list) and
                    all(isinstance(s, str) and s for s in job["command"]), "invalid QEMU launch entry")
            fd = os.open(job["console"], os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out:
                controller.boot(stage, job["command"], out, writable_rescue=args.writable_rescue)


if __name__ == "__main__":
    main()
