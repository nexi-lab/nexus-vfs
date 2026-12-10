"""Exercise a cached Cargo build script against a different checkout's specs."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        ["cargo", "check", "--locked", "-p", "contracts", "--message-format=json"],
        cwd=root, stdout=subprocess.PIPE, text=True, check=True,
    )
    source = root / "rust/contracts/build.rs"
    artifacts = (json.loads(line) for line in result.stdout.splitlines())
    script, = (Path(row["filenames"][0]) for row in artifacts
               if row["reason"] == "compiler-artifact" and Path(row["target"]["src_path"]) == source)

    with tempfile.TemporaryDirectory() as temp:
        checkout = Path(temp)
        package = checkout / "rust/contracts"
        package.mkdir(parents=True)
        shutil.copytree(root / "contracts", checkout / "contracts")
        registry = checkout / "contracts/rpc-error-codes/spec.json"
        spec = json.loads(registry.read_bytes())
        marker = "Generated from the active checkout"
        spec["FileNotFound"]["description"] = marker
        registry.write_text(json.dumps(spec), encoding="utf-8")
        output = checkout / "out"
        output.mkdir()
        run = subprocess.run(
            [script], cwd=package, env=os.environ | {"OUT_DIR": str(output), "CARGO_MANIFEST_DIR": str(package)},
            stdout=subprocess.PIPE, text=True, check=True,
        )
        assert marker in (output / "rpc_error_code.rs").read_text(encoding="utf-8"), "generator read a different checkout"
        inputs = [Path(line.removeprefix("cargo:rerun-if-changed=")) for line in run.stdout.splitlines()
                  if line.startswith("cargo:rerun-if-changed=")]
        assert any((package / path).resolve() == registry.resolve() for path in inputs)
        assert all(not path.is_absolute() and (package / path).is_file() for path in inputs)


if __name__ == "__main__":
    main()
