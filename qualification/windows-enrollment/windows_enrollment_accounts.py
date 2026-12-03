"""Roles used by the disposable Windows issuer-account qualification."""
import ctypes
from ctypes import wintypes
import grpc
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
from types import SimpleNamespace

from operator_agent_enrollment import Node
from windows_box import ManagedBox


role = sys.argv[1]
tools = Path(__file__).resolve().parent
root = tools.parent
desktop = root / "desktop"
private = root / "issuer"
published = root / "published"
inbox = root / "inbox"
project = desktop / "project"
daemon = tools / "nexusd-cluster.exe"
operator = tools / "nexus-agent-enroll.exe"
old_id, new_id = 71, 72
previous = tools / "previous"
active_versions = [previous, tools, previous, tools]


def claim(number):
    return dict(version=1, actor=f"codex-{number:032x}", workspace=str(project),
                threadId=f"10000000-0000-4000-8000-{number:012x}",
                operationId=f"20000000-0000-4000-8000-{number:012x}")


def publish(path, data):
    tmp = path.with_suffix(".partial")
    tmp.write_bytes(data)
    tmp.rename(path)


def receive(path, limit=16384):
    deadline = time.monotonic() + 150
    while not path.is_file() or path.stat().st_size == 0:
        if (published / "abort").exists() or time.monotonic() >= deadline:
            raise RuntimeError("fixture did not reach " + path.name)
        time.sleep(0.1)
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized fixture input")
    return data


def submit(name, data):
    # The parent creates every slot and grants only write-data on the file.
    # The desktop cannot replace a slot or create an entry in the inbox.
    create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    write_data, share_read, open_existing = 2, 1, 3
    raw = create(str(inbox / name), write_data, share_read, None, open_existing, 0, None)
    if raw == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    fd = msvcrt.open_osfhandle(raw, os.O_BINARY | os.O_WRONLY)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def cli(argv, data=None, env=None):
    result = subprocess.run(list(map(str, argv)), input=data, capture_output=True, env=env, timeout=35)
    if result.returncode:
        raise RuntimeError((Path(str(argv[0])).name, result.returncode,
                            result.stderr.decode(errors="replace")[-320:]))
    return result.stdout


def cold_copy(source, target):
    # Both processes have stopped before copying the private fixture's cold tree.
    # Fresh destination files inherit their receiving account's directory ACL.
    import stat
    for directory, folders, files in os.walk(source, followlinks=False):
        for name in [*folders, *files]:
            info = (Path(directory) / name).lstat()
            if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise RuntimeError("unexpected link in the synthetic cold state")
    shutil.copytree(source, target, copy_function=shutil.copyfile)


def cluster_identity(folder):
    return [(folder / "data/.node_id").read_bytes().hex(),
            hashlib.sha256((folder / "data/tls/ca.pem").read_bytes()).hexdigest()]


def issuer():
    node = Node(SimpleNamespace(daemon=previous / daemon.name, root=private / "runtime", taken=set(), output=private),
                "founder", "sharedzone")
    owner = ManagedBox(node, private / "runtime/box-owner", tools / "scode.exe", service=True)
    try:
        def run_stage(i):
            node.daemon = active_versions[i] / daemon.name
            owner.start()
            version = cli([node.daemon, "--version"]).decode().split()[1]
            expected = ["v0.8.29-rc.18", "v0.8.29-rc.19"][i % 2]
            assert version == expected
            publish(published / f"version-{i}", version.encode())

        publish(published / "address", node.address.encode())
        receive(inbox / "finished-0", 1)
        original_evidence = {i:receive(inbox / f"attempt-{i}.json") for i in range(1,30)}
        source = desktop / "cold-export"
        original = cluster_identity(source)
        cold_copy(source, node.root)
        assert cluster_identity(node.root) == original
        backups = private / "cold-backups"
        backups.mkdir()
        for i in range(1, 8):
            incoming = desktop / f"backup-{i}"
            checkpoint = backups / str(i)
            cold_copy(incoming, checkpoint)
            assert cluster_identity(checkpoint) == original
            check = cli([daemon, "doctor", "--data-dir", checkpoint/"data"])
            assert b"All checks look healthy" in check
        run_stage(1)
        receive(inbox / "ready", 1)
        ca = ssl.PEM_cert_to_DER_cert((node.data / "tls/ca.pem").read_text())
        registered = cli([daemon, "--bind-addr", node.address, "auth", "list"], env=node.env).split()
        for number in range(1, 30):
            raw = original_evidence[number]
            record = json.loads(raw)
            assert record["claim"] == claim(number)
            assert record["ownerNodeIdentity"] == f"nexus://zone/root/node/{old_id}"
            canonical = record["canonicalWorkspace"].removeprefix("\\\\?\\")
            assert os.path.normcase(canonical) == os.path.normcase(str(project))
            assert record["endpoint"] == "https://" + node.address
            assert record["caCertificateSha256"] == hashlib.sha256(ca).hexdigest()
            assert ("agent:" + claim(number)["actor"]).encode() in registered
            output = private / f"decision-{number}.sig"
            cli([daemon, "--data-dir", node.data, "endorse-enrollment-handoff",
                 "--approved-reservation-sha256", hashlib.sha256(raw).hexdigest(),
                 "--approved-destination", f"nexus://zone/root/node/{new_id}",
                 "--output", output], receive(inbox / "destination.pem"))
            publish(published / f"decision-{number}.sig", output.read_bytes())
        for i in (2, 3):
            receive(inbox / f"finished-{i-1}", 1)
            owner.stop()
            if i == 2:
                checkpoint = private / "candidate-checkpoint"
                node.root.rename(checkpoint)
                cold_copy(checkpoint, node.root)
            assert cluster_identity(node.root) == original
            run_stage(i)
        receive(inbox / "done", 1)
    finally:
        owner.stop()


def use_desktop(scratch):
    assert not ctypes.windll.shell32.IsUserAnAdmin(), "ordinary account required"
    legacy = Node(SimpleNamespace(daemon=previous / daemon.name, root=scratch, taken=set(), output=scratch),
                  "founder","sharedzone")
    legacy.address = receive(published / "address", 40).decode()
    assert legacy.address.startswith("127.0.0.1:") and legacy.address.removeprefix("127.0.0.1:").isdigit()
    legacy.env["NEXUS_ADVERTISE_ADDR"] = legacy.address
    legacy.data.mkdir(parents=True)
    (legacy.data / ".node_id").write_bytes(old_id.to_bytes(8, "big"))
    legacy.start()
    import atexit
    atexit.register(legacy.stop)
    initial_cluster = cluster_identity(legacy.root)
    invitation = dict(endpoint=legacy.address, token=(legacy.data / "tls/join-token").read_text().strip())
    data = legacy.data
    replacement = scratch / "next"
    carried = scratch / "signed-agent-bundles"
    replacement.mkdir()
    (replacement / ".node_id").write_bytes(new_id.to_bytes(8, "big"))
    cli([previous / daemon.name, "enroll", invitation["endpoint"], invitation["token"]],
        env=os.environ | {"NEXUS_DATA_DIR": str(replacement),
                          "NEXUS_IDENTITY_DIR": str(scratch / "next-identity")})
    original = scratch / "operator" / "original.json"
    active = original.with_name("active.json")

    def initialize(grant, version):
        cli([version / operator.name, "--initialize", "--grant", grant, "--data-dir", data,
             "--endpoint", "https://" + invitation["endpoint"], "--workspace-root", project])

    def invoke(version, grant, number, *flags):
        return json.loads(cli([version / operator.name, "--grant", grant, *flags], json.dumps(claim(number)).encode()))

    def stat(result):
        directory = Path(result["credentialDirectory"])
        config = json.loads((directory / "credential.json").read_bytes())
        credentials = grpc.ssl_channel_credentials(*[(directory / config[k]).read_bytes() for k in ("ca","key","cert")])
        with grpc.secure_channel(invitation["endpoint"], credentials,
                                 options=[("grpc.ssl_target_name_override", config["server_name"])]) as channel:
            response = channel.unary_unary("/nexus.grpc.vfs.NexusVFSService/Stat")(
                bytes([10,7]) + b"/agents", timeout=10, wait_for_ready=True)
        assert response.startswith(bytes([8,1])) and bytes([18,7])+b"/agents" in response
        assert bytes([136,1,1]) not in response

    project.mkdir()
    initialize(original, previous)
    rows = {i:invoke(previous, original, i) for i in range(1,30)}
    state = Path(json.loads(original.read_bytes())["stateDirectory"])
    def record(i):
        receipt = rows[i]
        actor = claim(i)["actor"]
        assert receipt["actor"] == actor and receipt["operationId"] == claim(i)["operationId"]
        directory = Path(receipt["credentialDirectory"])
        assert directory.samefile(data / "agents" / actor)
        inode = (directory / "agent-key.pem").stat().st_ino
        assert inode
        return [(state / (actor + suffix)).read_bytes() for suffix in (".attempt.json",".result.json")], inode
    original_records = {i:record(i) for i in rows}
    def check(i):
        for number, result in rows.items():
            assert record(number) == original_records[number]
            stat(result)
            if i == 0:
                assert invoke(previous,original,number,"--receipt-only") == result

    check(0)
    legacy.stop()
    owner = ManagedBox(legacy, scratch/"box-owner", tools/"scode.exe")
    owner.start()
    try:
        for row in rows.values():
            stat(row)
    finally:
        owner.stop()
    owner.retire_local_owner()
    (data / "agents").rename(carried)
    exported = desktop / "cold-export"
    cold_copy(legacy.root, exported)
    assert cluster_identity(exported) == initial_cluster
    for i in range(1, 8):
        cold_copy(exported, desktop / f"backup-{i}")
    for number, (docs, _) in original_records.items():
        submit(f"attempt-{number}.json", docs[0])
    submit("finished-0", b"1")
    receive(published / "version-1")
    for i in range(1, 8):
        shutil.rmtree(desktop / f"backup-{i}")
    shutil.rmtree(exported)
    shutil.rmtree(legacy.root)
    assert not exported.exists() and not legacy.root.exists()
    for name in ("ca-key.pem", "node-key.pem"):
        try:
            with (private / "runtime/founder/data/tls" / name).open("rb"):
                raise AssertionError("issuer custody was not isolated")
        except PermissionError:
            pass
    for i in range(1, 8):
        try:
            list((private / "cold-backups" / str(i)).iterdir())
        except PermissionError:
            continue
        raise AssertionError("desktop can list protected fixture backup")
    data.parent.mkdir()
    replacement.rename(data)
    carried.rename(data / "agents")
    initialize(active, tools)
    assert invoke(tools, active, 1, "--receipt-only")["outcome"] == "unknown"
    submit("destination.pem", (data / "tls/node.pem").read_bytes())
    submit("ready", b"1")
    for number, row in rows.items():
        proof = receive(published / f"decision-{number}.sig")
        publish(state / (row["actor"] + ".handoff.sig"), proof)
        assert invoke(tools, active, number, "--receipt-only") == row
    assert invoke(tools, active, 1, "--receipt-only") == rows[1]
    current = invoke(tools, active, 30)
    assert current["actor"] == claim(30)["actor"]
    assert invoke(tools, active, 30, "--receipt-only") == current
    check(1)
    stat(current)
    submit("finished-1", b"1")
    receive(published / "version-2")
    # Rolling back the issuer executable keeps the issuer in its protected account.
    # The new desktop Node can settle only its own or individually endorsed operations.
    assert invoke(previous, active, 1, "--receipt-only") == rows[1]
    assert invoke(previous, active, 30, "--receipt-only") == current
    for number, receipt in rows.items():
        assert invoke(previous, active, number, "--receipt-only") == receipt
    check(2)
    stat(current)
    submit("finished-2", b"1")
    receive(published / "version-3")
    check(3)
    for number, receipt in rows.items():
        assert invoke(tools, active, number, "--receipt-only") == receipt
    stat(current)
    assert invoke(tools, active, 30, "--receipt-only") == current
    assert invoke(tools, active, 1, "--receipt-only") == rows[1]
    submit("done", b"1")


if __name__ == "__main__":
    for key in list(os.environ):
        if key.startswith("NEXUS_"):
            del os.environ[key]
    try:
        with tempfile.TemporaryDirectory(dir={"issuer": private, "desktop": desktop}[role]) as work:
            home = Path(work) / "home"
            home.mkdir()
            os.environ.update(HOME=str(home), USERPROFILE=str(home), NO_COLOR="1")
            if role == "issuer":
                issuer()
            else:
                use_desktop(Path(work))
    except Exception as error:
        # Readiness and subprocess diagnostics may contain fixture invite data.
        frames = traceback.extract_tb(error.__traceback__)
        where = " > ".join(f"{frame.name}:{frame.lineno}" for frame in frames)
        print(f"{role} {type(error).__name__} at {where}", file=sys.stderr, flush=True)
        sys.exit(1)
