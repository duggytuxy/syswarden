"""Render both builders' prospective DEB hooks without running any of them."""

from pathlib import Path
import os
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path.cwd()))
from scripts.ci import package_deb_removal_policy as policy
from scripts.ci import package_deb_shared_directories as shared
from scripts.ci import package_deb_terminal_v2 as terminal
from scripts.ci.package_lifecycle_contract_test import PackageLifecycleContractTests


def render(destination):
    PackageLifecycleContractTests.setUpClass()
    recipes = PackageLifecycleContractTests()
    image = destination / "cli"
    config = destination / "admission.cfg"
    config.write_bytes(policy.render(image))
    for label, generate in (("local", recipes.local_build_script), ("workflow", recipes.script)):
        source = destination / label
        source.mkdir()
        for phase in ("preinst", "postinst", "prerm", "postrm"):
            script = phase + ".sh"
            # The executable unit fixtures localize root ownership.
            # Preserve the original root identity for the packaged controls.
            with patch.object(os, "getuid", return_value=0), patch.object(os, "getgid", return_value=0):
                (source / script).write_text(generate(script) + "\n", encoding="utf-8")
        for package in ("syswarden", "syswarden-base"):
            hooks = source / package
            variant = source / (package + "-input")
            variant.mkdir()
            for script in source.glob("*.sh"):
                with (variant / script.name).open("wb") as output:
                    subprocess.run(
                        ["/bin/bash", "-ec", '. scripts/ci/package_variant_metadata.sh\n'
                         'syswarden_render_local_package_hook "$1"', "render-hook", str(script)],
                        env={"PATH": "/usr/bin:/bin", "PACKAGE_NAME": package}, stdout=output, check=True,
                    )
            shared.prepare_hooks(variant, hooks, package)
            policy.prepare_maintainer_hooks(hooks, package, image, config)
            terminal.prepare(hooks, package)


if __name__ == "__main__":
    render(Path(os.environ["DEB_PROFILE_TEST_DIR"]))
