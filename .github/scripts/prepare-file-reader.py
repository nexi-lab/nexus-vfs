"""Install a pinned released daemon for mixed-version tests on a native CI runner."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys


RELEASE = "v0.8.29-rc.21"
DIGESTS = {
    "linux-x86_64": "8add28ad5bafdb27eaf928222c2aa8772e04cf46670f1d85e2499cf117df5d40",
    "linux-aarch64": "2a94b2ab4536ac342cb137c862bb4014c026085b408504cb5072759276b30cb7",
    "macos-x86_64": "a4dfca1f89c57119f5ab83f1f312a29fd00506b27f21dfdd6c3a8b67c6013450",
    "macos-aarch64": "73a2a2f729425e0f91b0fbc281cd973bdc5334425a51cdc8fa77cc97f6b7500d",
    "windows-x86_64": "692eee01a431d2fa266174ba1c1faa75e127214132795fcb4e4d751952f8c1d8",
    "windows-aarch64": "35540a4cb2b556edba3cb20c2cebb5ad02d06ad41585e2b7947363cd502000ea",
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
