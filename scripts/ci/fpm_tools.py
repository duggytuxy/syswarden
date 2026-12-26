"""Install a private, locked FPM toolset for Linux AMD64 package builds."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

LOCK = Path(__file__).with_name("fpm") / "archives.sha256"
FPM = "1.17.0"
MAX_GEM = 4 * 1024 * 1024


def parse_lock(checksums: str, graph: str) -> dict[str, str]:
    """Compare the archive set with the application inventory scanned by Trivy."""
    archives = {}
    names = set()
    for line in checksums.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (([a-z][a-z-]*)-[0-9]+(?:\.[0-9]+)+\.gem)", line)
        if not match or match[3] in names:
            raise ValueError("Invalid or repeated package in the FPM lock")
        names.add(match[3])
        archives[match[2]] = match[1]
    packages = re.findall(r"^    ([a-z][a-z-]*) \(([0-9.]+)\)$", graph, re.MULTILINE)
    if sorted(archives) != sorted(f"{name}-{v}.gem" for name, v in packages):
        raise ValueError("FPM lock does not match the scanned Bundler inventory")
    if f"fpm-{FPM}.gem" not in archives or len(archives) != 11:
        raise ValueError("Review the complete FPM dependency set")
    return archives


def fetch(name: str) -> bytes:
    connection = http.client.HTTPSConnection("rubygems.org", timeout=30)
    try:
        connection.request("GET", "/gems/" + name)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Failed to retrieve {name} (HTTP {response.status})")
        return response.read(MAX_GEM + 1)
    finally:
        connection.close()


def stage(directory: Path, cache: Path | None, archives: dict[str, str]) -> None:
    for name, digest in archives.items():
        if cache is None:
            data = fetch(name)
        else:
            fd = os.open(cache / name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(f"Expected a regular file for {name}")
                data = stream.read(MAX_GEM + 1)
        if not 0 < len(data) <= MAX_GEM or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Failed integrity check for {name}")
        with (directory / name).open("xb") as target:
            target.write(data)


def install(root: Path, cache: Path | None) -> Path:
    archives = parse_lock(LOCK.read_text(encoding="ascii"),
                          LOCK.with_name("Gemfile.lock").read_text(encoding="ascii"))
    private = Path(tempfile.mkdtemp(prefix="fpm-", dir=root.resolve(strict=True)))
    try:
        stage(private, cache, archives)
        home = private / "gems"
        env = dict(PATH="/usr/bin:/bin", HOME=str(private), GEM_HOME=str(home),
                   GEM_PATH=str(home), LANG="C.UTF-8")
        subprocess.run(
            ["/usr/bin/ruby3.2", "/usr/bin/gem3.2", "install", "--norc",
             "--local", "--no-document", "--install-dir", str(home),
             "--bindir", str(home / "bin"), *archives],
            cwd=private, env=env, check=True, stdout=subprocess.DEVNULL,
        )
        actual = {p.stem + ".gem" for p in (home / "specifications").glob("*.gemspec")}
        if actual != set(archives):
            raise ValueError("Installed FPM dependencies differ from the lock")
        # Export only the packager. Keep unrelated commands and Ruby environments intact.
        binary = private / "bin" / "fpm"
        binary.parent.mkdir(mode=0o700)
        binary.write_text(
            "#!/bin/sh\n"
            "unset RUBYOPT RUBYLIB RUBYGEMS_GEMDEPS BUNDLE_GEMFILE\n"
            f"export GEM_HOME={shlex.quote(str(home))} GEM_PATH={shlex.quote(str(home))}\n"
            'exec /usr/bin/ruby3.2 "$GEM_HOME/bin/fpm" "$@"\n',
            encoding="utf-8",
        )
        binary.chmod(0o700)
        if subprocess.check_output([binary, "--version"], env=env, cwd=private, text=True).strip() != FPM:
            raise ValueError("Unexpected FPM version")
        return binary
    except BaseException:
        shutil.rmtree(private)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="Trusted private build directory")
    parser.add_argument("--cache", type=Path, help="Read locked archives locally without downloads")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("Linux AMD64 required")
    if any(c in str(args.root.resolve()) for c in "\n\r:"):
        parser.error("Invalid build path")
    print(install(args.root, args.cache))


if __name__ == "__main__":
    main()
