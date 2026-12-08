"""Verify Node-owner and enrolled-client discovery from an extracted package."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from operator_agent_enrollment import node_id, port_pair


def start(stack, binary, env, log_path):
    log = stack.enter_context(log_path.open("wb"))
    process = subprocess.Popen([binary], env=env, stdout=log, stderr=subprocess.STDOUT)

    def stop():
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    stack.callback(stop)
    deadline = time.monotonic() + 60
    while b"VFS data plane ready" not in log_path.read_bytes():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"{log_path.stem} did not become ready")
        time.sleep(0.1)


def cli(binary, env, *args):
    result = subprocess.run([binary, *args], env=env, capture_output=True, timeout=45)
    if result.returncode:
        raise RuntimeError(f"fixture command {args[0]} exited {result.returncode}")
    return result.stdout.decode().strip()


def qualify_client(package, root, issued_bundle, ca_digest, address, probe_option, probe_path):
    home = root / "client home"
    agents = home / "agents"
    actor = issued_bundle.name
    shutil.copytree(issued_bundle, agents / actor)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("NEXUS_")}
    profile = root / "separate OS profile"
    profile.mkdir()
    env.update(HOME=str(home), USERPROFILE=str(profile))
    target = home / ".nexus/run/node.json"
    service = "localhost:" + address.rsplit(":", 1)[1]
    command = [sys.executable, package / "scripts/cluster/publish-node-record.py", "--role", "client",
               "--endpoint", service, "--zone", "sharedzone", "--agent", actor,
               "--agents-dir", agents, probe_option, probe_path, "--ca-cert-sha256"]

    def publish(digest, *flags):
        return subprocess.run([*command, digest, *flags], env=env, cwd=home,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=60)

    for digest, flags, error in [("0" * 64, [], "CA certificate differs"),
                                 (ca_digest, ["--mount-zone", "/sessions=other"], "expected mounted zone")]:
        rejected = publish(digest, *flags, "--publish")
        assert rejected.returncode and error in rejected.stderr, rejected.stderr
        assert not target.exists()
    for status, flags in [("validated-not-published", []), ("published", ["--publish"]),
                          ("already-published", ["--publish"])]:
        result = publish(ca_digest, *flags)
        assert result.returncode == 0, result.stderr
        receipt = json.loads(result.stdout)
        assert Path(receipt["target"]) == target, "publisher and client selected different homes"
        assert receipt["status"] == status and len(receipt["authenticatedProbes"]) == 6
        assert target.exists() == bool(flags)
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "version": 1, "endpoint": service, "agents_dir": str(agents), "role": "client", "zone": "sharedzone"}
    assert not (home / ".node_id").exists()
    assert not (profile / ".nexus").exists()


def qualify(package, probe_option, probe_path, root):
    binary = package / ("nexusd-cluster.exe" if os.name == "nt" else "nexusd-cluster")
    launcher = package / "scripts/cluster/start-founder.sh"
    home = root / "new owner"
    home.mkdir()
    base = {k: v for k, v in os.environ.items() if not k.upper().startswith("NEXUS_")}
    base.update(HOME=str(home), USERPROFILE=str(home), NEXUSD_BIN=binary.as_posix(),
                NEXUS_RECORD_PYTHON=Path(sys.executable).as_posix(), RUST_LOG="info")
    taken = set()

    def environment(name):
        addr = f"127.0.0.1:{port_pair(taken)}"
        return dict(base, NEXUS_BIND_ADDR=addr, NEXUS_ADVERTISE_ADDR=addr,
                    NEXUS_DATA_DIR=(root / name / "data").as_posix(),
                    NEXUS_IDENTITY_DIR=(root / name / "identity").as_posix())

    owner = environment("founder")
    owner.update(NEXUS_CLUSTER_INIT="sharedzone", NEXUS_ACCEPT_ENROLLMENTS="true")
    peer = environment("learner")
    peer["NEXUS_PEERS"] = owner["NEXUS_ADVERTISE_ADDR"]
    with ExitStack() as stack:
        token = cli(binary, owner, "enroll-token")
        start(stack, binary, owner, root / "founder.log")
        cli(binary, peer, "enroll", peer["NEXUS_PEERS"], token)
        cli(binary, peer, "join", peer["NEXUS_PEERS"], "sharedzone", "/shared", "--as", "learner")
        start(stack, binary, peer, root / "learner.log")
        cli(binary, owner, "auth", "mint", "--subject-type", "agent", "--subject-id", "probe",
            "--name", "Owner publication check")
        data = Path(owner["NEXUS_DATA_DIR"])
        expected_id = str(node_id(data))
        assert expected_id != str(node_id(Path(peer["NEXUS_DATA_DIR"])))
        record = home / ".nexus/run/node.json"
        bash = shutil.which("bash")
        if not bash:
            raise RuntimeError("Bash is required to run the packaged role launcher")
        command = [bash, launcher.as_posix(), "--publish-node-record", "--agent", "probe",
                   probe_option, probe_path.as_posix(), "--node-id-sha256",
                   hashlib.sha256((data / ".node_id").read_bytes()).hexdigest()]

        def publish(endpoint, *arguments):
            return subprocess.run([*command, "--endpoint", endpoint, *arguments], cwd=root,
                                  env=owner, capture_output=True, encoding="utf-8", errors="replace", timeout=60)

        wrong = publish(peer["NEXUS_ADVERTISE_ADDR"], "--publish")
        assert wrong.returncode and "does not identify the Node" in wrong.stderr, wrong.stderr
        assert not record.exists()
        address = owner["NEXUS_ADVERTISE_ADDR"]
        expected_probes = {(op, path) for op in ("stat", "readdir")
                           for path in ("/agents", "/conversations", "/sessions")}
        for expected, flags in [("validated-not-published", []), ("published", ["--publish"]),
                                ("already-published", ["--publish"])]:
            result = publish(address, *flags)
            assert result.returncode == 0, result.stderr
            receipt = json.loads(result.stdout)
            assert receipt["status"] == expected and receipt["servingNodeId"] == expected_id
            assert {(p["operation"], p["path"]) for p in receipt["authenticatedProbes"]} == expected_probes
            if flags:
                assert json.loads(record.read_text(encoding="utf-8")) == receipt["record"]
                assert receipt["record"]["endpoint"] == address
            else:
                assert not record.exists()
        actor = "remote-reader"
        cli(binary, owner, "auth", "mint", "--subject-type", "agent", "--subject-id", actor,
            "--name", "Enrolled client check")
        ca_digest = hashlib.sha256((data / "tls/ca.pem").read_bytes()).hexdigest()
        qualify_client(package, root, data / "agents" / actor, ca_digest, address, probe_option, probe_path)
        print("Verified owner and client publication, refused the other Node, wrong CA and wrong Stat zone.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    client = parser.add_mutually_exclusive_group(required=True)
    client.add_argument("--client", type=Path)
    client.add_argument("--grpcurl", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="nexus-node-record-") as directory:
        qualify(args.package.resolve(strict=True), "--client" if args.client else "--grpcurl",
                (args.client or args.grpcurl).resolve(strict=True), Path(directory))
