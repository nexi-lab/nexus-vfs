"""Isolated mTLS daemon and client operations for packaged lease rehearsals."""

import base64
import contextlib
import json
import os
from pathlib import Path
import subprocess
import time

PROTO = Path(__file__).resolve().parents[2] / "proto"
ZONE = "sharedzone"
SEAT = "/shared/receiver"
RAFT_PROTO = "nexus/raft/transport.proto"
VFS_PROTO = "nexus/grpc/vfs/vfs.proto"


def checked(args, env):
    result = subprocess.run(
        args, env=env, cwd=env["HOME"], capture_output=True, text=True, timeout=35, encoding="utf-8"
    )
    if result.returncode:
        raise RuntimeError(
            f"{Path(args[0]).name} exited {result.returncode}: {result.stderr[-450:]}"
        )
    return result.stdout.strip()


def environment(root, addr):
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
    (root / "home").mkdir(parents=True, exist_ok=True)
    env.update(
        HOME=str(root / "home"),
        USERPROFILE=str(root / "home"),
        LOCALAPPDATA=str(root / "home/local"),
        APPDATA=str(root / "home/roaming"),
        XDG_DATA_HOME=str(root / "home/xdg"),
        NEXUS_DATA_DIR=str(root / "data"),
        NEXUS_IDENTITY_DIR=str(root / "identity"),
        NEXUS_ROOT_FS=str(root / "files"),
        NEXUS_ADVERTISE_ADDR=addr,
        NEXUS_SC_SNAPSHOT_THRESHOLD="4",
        RUST_LOG="info,h2=warn,hyper=warn",
    )
    (root / "files").mkdir(exist_ok=True)
    return env


@contextlib.contextmanager
def serve(binary, root, addr, founding=False, args=()):
    env = environment(root, addr)
    args = [binary, "--bind-addr", addr, *args]
    if founding:
        args += ["--cluster-init", ZONE, "--cluster-init-mount", "/shared=" + ZONE]
    with (root / "process.log").open("wb") as log:
        proc = subprocess.Popen(args, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 65
        while b"VFS data plane ready" not in (root / "process.log").read_bytes():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(
                    "isolated process readiness failed: "
                    + (root / "process.log").read_text(errors="replace")[-600:]
                )
            time.sleep(0.15)
        yield env
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def rpc(env, addr, service, method, req, client=None):
    tls = Path(env["NEXUS_DATA_DIR"]) / "tls"
    cert, key = (
        (client / "agent.pem", client / "agent-key.pem")
        if client
        else (tls / "node.pem", tls / "node-key.pem")
    )
    schema = VFS_PROTO if client else RAFT_PROTO
    out = checked(
        [
            "grpcurl",
            "-max-time",
            "8",
            "-authority",
            "nexus-node",
            "-cacert",
            tls / "ca.pem",
            "-cert",
            cert,
            "-key",
            key,
            "-import-path",
            PROTO,
            "-proto",
            schema,
            "-d",
            json.dumps(req),
            addr,
            service + "/" + method,
        ],
        env,
    )
    reply = json.loads(out)
    assert not reply.get("isError"), base64.b64decode(reply["errorPayload"]).decode(
        errors="replace"
    )
    return reply


def vfs(env, addr, client, method, req):
    return rpc(env, addr, "nexus.grpc.vfs.NexusVFSService", method, req, client)


def lock(env, addr, client, holder=""):
    return vfs(env, addr, client, "Lock", {"path": SEAT, "timeoutMs": "300000", "lockId": holder})
