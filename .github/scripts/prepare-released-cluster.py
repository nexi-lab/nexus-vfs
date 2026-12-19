"""Install a pinned released daemon for mixed-version tests on a native CI runner."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys


RELEASE = "v0.8.29-rc.23"
DIGESTS = {
    "linux-x86_64": "5dc673d754da31a17ff9f0ced6115470f9e22562082afd29875deeb2024509ad",
    "linux-aarch64": "5dcbcb05bb724edf2453bc6133e2996f5c8ba01355b962625ffa6d36cd68201d",
    "macos-x86_64": "bb929402f2860173b402d0eceed734430bc950f5d6e19e1b523b33189201fb63",
    "macos-aarch64": "d47b7ea00e992f952a75a7d544febd2625deaf87299f49f4fb49ad41a3ab52d2",
    "windows-x86_64": "fade55bd1e6adf8534ff3771db5156490c46b7153da5c7e990415c6669d2a240",
    "windows-aarch64": "c9adf542130a8a634b946791c9a4931258549755bd74491ae100b17d21b6e1ae",
}


def main():
    system = os.environ["RUNNER_OS"].lower()
    arch = {"X64": "x86_64", "ARM64": "aarch64"}[os.environ["RUNNER_ARCH"]]
    target = f"{system}-{arch}"
    digest = DIGESTS[target]
    package = f"nexusd-cluster-{target}"
    root = Path(os.environ["RUNNER_TEMP"]) / "file-reader-prior"
    root.mkdir(exist_ok=True)
    windows = system == "windows"
    archive = root / (package + (".zip" if windows else ".tar.gz"))
    subprocess.run(
        [
            "gh", "release", "download", RELEASE, "--repo", "nexi-lab/nexus-vfs",
            "--pattern", archive.name, "--dir", str(root), "--clobber",
        ],
        check=True,
    )
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != digest:
            sys.exit(f"{archive.name} did not match its pinned SHA-256")

    shutil.unpack_archive(archive, root)
    binary = root / package / ("nexusd-cluster.exe" if windows else "nexusd-cluster")
    if not binary.is_file():
        sys.exit(f"{archive.name} did not contain {binary.name}")

    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"binary={binary}", file=output)


if __name__ == "__main__":
    main()
