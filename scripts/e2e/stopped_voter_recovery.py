"""Qualify the last stopped state of a sole voter in a fresh directory."""

import argparse
import base64
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from operator_agent_enrollment import digest, port_pair

from lease_cluster import SEAT, ZONE, checked, environment, lock, rpc, serve, vfs

FILE_PATH = "/shared/final-payload"
PAYLOAD = b"final acknowledged data in the stopped single-voter backup"


def voter(env, addr):
    deadline = time.monotonic() + 35
    while True:
        status = rpc(env, addr, "nexus.raft.ZoneApiService", "GetClusterInfo", {"zoneId": ZONE})
        if status.get("isLeader"):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"election did not complete: {status}")
        time.sleep(0.15)
    assert status["nodeId"] == status["leaderId"]
    assert [v["id"] for v in status["config"]["voters"]] == [status["nodeId"]]
    assert not status["config"].get("learners") and not status["config"].get("witnesses")
    return status


def hashes(root):
    return {str(p.relative_to(root)): digest(p) for p in root.rglob("*") if p.is_file()}


def qualify(root, binary, previous):
    original, backup, restored = (root / n for n in ["original", "offline-backup", "restored"])
    addr = f"127.0.0.1:{port_pair(set())}"
    with serve(binary, original, addr, founding=True) as env:
        voter(env, addr)
    env = environment(original, addr)
    bundle = Path(
        checked(
            [
                binary,
                "auth",
                "mint",
                "--subject-type",
                "agent",
                "--subject-id",
                "original-receiver",
                "--name",
                "cold-copy",
            ],
            env,
        )
    )
    assert bundle.resolve().is_relative_to(original.resolve())
    agent = root / "original-client"
    shutil.copytree(bundle, agent)
    with serve(binary, original, addr) as env:
        before = voter(env, addr)
        grant = lock(env, addr, agent)
        assert grant["acquired"]
        holder = grant["lockId"]
        rpc(
            env,
            addr,
            "nexus.raft.ZoneTransportService",
            "PrepareAdvisoryLeaseReaderV1",
            {"zoneId": ZONE, "leaderTerm": before["term"]},
        )
        for i in range(8):
            vfs(env, addr, agent, "Write", {"path": f"/shared/entry-{i}", "content": "eA=="})
        ack = vfs(
            env,
            addr,
            agent,
            "Write",
            {"path": FILE_PATH, "content": base64.b64encode(PAYLOAD).decode()},
        )
        assert int(ack["size"]) == len(PAYLOAD)
        assert lock(env, addr, agent, holder)["lockId"] == holder
    # Move the stopped source out of reach before opening a separate restored copy.
    for dirname in ["data", "identity", "files"]:
        shutil.copytree(original / dirname, backup / dirname)
    original.rename(root / "fenced-original")
    assert not original.exists()
    saved = hashes(backup)
    shutil.copytree(backup, restored)
    assert saved == hashes(restored)
    env = environment(restored, addr)
    doctor_args = ["doctor", "--data-dir", env["NEXUS_DATA_DIR"], "--zone", ZONE]
    checked([binary, *doctor_args], env)
    incompatible = subprocess.run(
        [previous, *doctor_args],
        capture_output=True,
        text=True,
        env=env,
        cwd=env["HOME"],
        timeout=30,
    )
    assert (
        incompatible.returncode
        and "unsupported Raft log-boundary format" in incompatible.stdout + incompatible.stderr
    ), (incompatible.returncode, incompatible.stdout[-450:], incompatible.stderr[-450:])
    with serve(binary, restored, addr) as env:
        after = voter(env, addr)
        assert before["nodeId"] == after["nodeId"] and int(after["term"]) > int(before["term"])
        read = vfs(env, addr, agent, "Read", {"path": FILE_PATH})
        stat = vfs(env, addr, agent, "Stat", {"path": FILE_PATH})
        assert base64.b64decode(read["content"]) == PAYLOAD
        assert stat["found"] and stat["zoneId"] == ZONE
        assert read["contentId"] == stat["contentId"] == ack["contentId"]
        assert not lock(env, addr, agent).get("acquired")
        assert lock(env, addr, agent, holder)["lockId"] == holder
        assert vfs(env, addr, agent, "Unlock", {"path": SEAT, "lockId": holder})["released"]
        assert lock(env, addr, agent)["lockId"] != holder
    assert not original.exists() and saved == hashes(backup)
    return {
        "candidateSha256": digest(binary),
        "previousSha256": digest(previous),
        "backupFiles": len(saved),
        "contentBytes": len(PAYLOAD),
        "voters": len(after["config"]["voters"]),
        "termBefore": int(before["term"]),
        "termAfter": int(after["term"]),
        "passed": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True, help="candidate nexusd-cluster")
    parser.add_argument(
        "--previous-daemon",
        type=Path,
        required=True,
        help="released daemon predating the lease reader",
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with Python assertions enabled.")
    if shutil.which("grpcurl") is None:
        parser.error("grpcurl is required on PATH.")
    candidate = args.daemon.resolve(strict=True)
    previous = args.previous_daemon.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nexus-stopped-founder-") as scratch:
        result = qualify(Path(scratch), candidate, previous)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
