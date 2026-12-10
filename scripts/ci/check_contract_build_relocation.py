"""Exercise the cached contract generators against a different checkout."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        ["cargo", "build", "--locked", "-p", "contracts", "--bin", "contractgen", "--message-format=json"],
        cwd=root, stdout=subprocess.PIPE, text=True, check=True,
    )
    source = root / "rust/contracts/build.rs"
    artifacts = [row for line in result.stdout.splitlines()
                 if (row := json.loads(line))["reason"] == "compiler-artifact"]
    script, = (Path(row["filenames"][0]) for row in artifacts if Path(row["target"]["src_path"]) == source)
    cli, = (row["executable"] for row in artifacts if row["target"]["name"] == "contractgen")

    with tempfile.TemporaryDirectory() as temp:
        checkout = Path(temp)
        package = checkout / "rust/contracts"
        (package / "src").mkdir(parents=True)
        shutil.copy(root / "rust/contracts/Cargo.toml", package)
        shutil.copy(root / "rust/contracts/src/constants.rs", package / "src")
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

        projection = checkout / "contracts/zone-id/tenant-zone-id-create.schema.gen.json"
        original = projection.read_bytes()
        projection.write_text("{}\n", encoding="utf-8")
        in_cargo = os.environ | {"CARGO_MANIFEST_DIR": str(package)}
        direct = {key: value for key, value in in_cargo.items() if key != "CARGO_MANIFEST_DIR"}
        for env in (in_cargo, direct):
            drift = subprocess.run([cli, "--check"], cwd=package, env=env, capture_output=True, text=True)
            paths = [Path(line.strip()).resolve() for line in drift.stderr.splitlines() if line.startswith("  ")]
            assert drift.returncode and paths == [projection.resolve()], "contractgen checked the wrong projection"
        subprocess.run([cli], cwd=package, env=direct, check=True)
        assert projection.read_bytes() == original


if __name__ == "__main__":
    main()
