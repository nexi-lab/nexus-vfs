"""Qualify a mixed-version voting majority before activating revisioned leases."""

import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import tempfile
import time

from lease_cluster import SEAT, ZONE, checked, environment, lock, rpc, serve, vfs
from operator_agent_enrollment import digest, node_id, port_pair


def wait_roster(caller, endpoints, voters):
    deadline = time.monotonic() + 60
    while True:
        views = [
            rpc(caller, addr, "nexus.raft.ZoneApiService", "GetClusterInfo", {"zoneId": ZONE})
            for addr in endpoints
        ]
        ids = {str(v) for v in voters}
        leaders = [v for v in views if v.get("isLeader") and v.get("nodeId") == v.get("leaderId")]
        if len(leaders) == 1 and all(
            v.get("leaderId") == leaders[0]["nodeId"]
            and v.get("term") == leaders[0]["term"]
            and {m["id"] for m in v.get("config", {}).get("voters", [])} == ids
            and not v.get("config", {}).get("learners")
            and not v.get("config", {}).get("witnesses")
            for v in views
        ):
            return leaders[0]
        if time.monotonic() >= deadline:
            raise RuntimeError(f"voting configuration did not converge: {views}")
        time.sleep(0.15)


def prepare(caller, endpoint, term):
    rpc(
        caller,
        endpoint,
        "nexus.raft.ZoneTransportService",
        "PrepareAdvisoryLeaseReaderV1",
        {"zoneId": ZONE, "leaderTerm": term},
    )


def qualify(root, candidate, previous):
    founder, released, peer = [root / label for label in ("founder", "released", "peer")]
    taken = set()
    addresses = [f"127.0.0.1:{port_pair(taken)}" for _ in range(3)]
    first, old, other = addresses
    with serve(candidate, founder, first, founding=True):
        pass
    caller = environment(founder, first)
    agent = Path(
        checked(
            [
                candidate,
                "auth",
                "mint",
                "--subject-type",
                "agent",
                "--subject-id",
                "original-receiver",
                "--name",
                "rolling",
            ],
            caller,
        )
    )
    with serve(candidate, founder, first, args=["--accept-enrollments"]), ExitStack() as online:
        token = (founder / "data/tls/join-token").read_text(encoding="utf-8").strip()
        ids = [node_id(founder / "data")]
        for binary, path, addr in [(previous, released, old), (candidate, peer, other)]:
            env = environment(path, addr)
            checked([binary, "enroll", first, token], env)
            checked([binary, "join", first, ZONE, "/shared", "--as", "voter"], env)
            member_stack = online.enter_context(ExitStack())
            member_stack.enter_context(serve(binary, path, addr, args=["--peers", first]))
            ids.append(node_id(path / "data"))
            wait_roster(caller, addresses[: len(ids)], ids)
            if path == released:
                old_process = member_stack
            else:
                other_process = member_stack
        original = wait_roster(caller, addresses, ids)
        by_id = {
            str(node): (environment(path, addr), addr)
            for node, path, addr in zip(ids, [founder, released, peer], addresses)
        }
        issuer, leader_addr = by_id[original["nodeId"]]
        holder = lock(caller, leader_addr, agent)["lockId"]
        try:
            prepare(issuer, old, original["term"])
        except RuntimeError as error:
            assert "Unimplemented" in str(error), str(error)
        else:
            raise AssertionError("previous voter acknowledged the lease reader")
        # With the other candidate stopped, both releases must persist this write.
        other_process.close()
        mixed = wait_roster(caller, [first, old], ids)
        _, leader_addr = by_id[mixed["nodeId"]]
        assert lock(caller, old, agent, holder)["lockId"] == holder
        transcript = "/shared/mixed-majority"
        payload = b"acknowledged by both releases"
        vfs(
            caller,
            leader_addr,
            agent,
            "Setattr",
            {"path": transcript, "entryType": 4, "ioProfile": "wal,memory"},
        )
        appended = vfs(
            caller,
            leader_addr,
            agent,
            "StreamWriteNowait",
            {"path": transcript, "data": base64.b64encode(payload).decode()},
        )
        assert int(appended.get("offset", 0)) == 0
        online.enter_context(serve(candidate, peer, other, args=["--peers", first]))
        wait_roster(caller, addresses, ids)
        old_process.close()
        with serve(candidate, released, old, args=["--peers", first]):
            assert node_id(released / "data") == ids[1]
            leader = wait_roster(caller, addresses, ids)
            leader_env, _ = by_id[leader["nodeId"]]
            for addr in addresses:
                prepare(leader_env, addr, leader["term"])
            contents = vfs(
                caller,
                old,
                agent,
                "StreamReadAt",
                {"path": transcript, "offset": "0", "blocking": True, "timeoutMs": "5000"},
            )
            assert (
                base64.b64decode(contents["data"]) == payload and int(contents["nextOffset"]) == 1
            )
            assert not lock(caller, old, agent).get("acquired")
            assert lock(caller, old, agent, holder)["lockId"] == holder
            assert vfs(caller, old, agent, "Unlock", {"path": SEAT, "lockId": holder})["released"]
    return {
        "candidateSha256": digest(candidate),
        "previousSha256": digest(previous),
        "voters": len(ids),
        "contentBytes": len(payload),
        "passed": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--previous-daemon", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or not shutil.which("grpcurl"):
        parser.error("Use Python with assertions enabled and grpcurl on PATH.")
    with tempfile.TemporaryDirectory(prefix="nexus-rolling-voters-") as scratch:
        print(
            json.dumps(
                qualify(
                    Path(scratch),
                    args.daemon.resolve(strict=True),
                    args.previous_daemon.resolve(strict=True),
                ),
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
