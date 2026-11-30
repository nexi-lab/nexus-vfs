"""Roles used by the disposable Windows issuer-account qualification."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
from types import SimpleNamespace

from operator_agent_enrollment import Node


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


def claim(digit):
    return dict(version=1, actor="codex-" + digit * 32, workspace=str(project),
                threadId="10000000-0000-4000-8000-00000000000" + digit,
                operationId="20000000-0000-4000-8000-00000000000" + digit)


def publish(path, data):
    tmp = path.with_suffix(".partial")
    tmp.write_bytes(data)
    tmp.rename(path)


def receive(path, limit=16384):
    deadline = time.monotonic() + 90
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


def issuer():
    node = Node(SimpleNamespace(daemon=daemon, root=private, taken=set(), output=private),
                "founder", "sharedzone")
    try:
        node.start()
        invite = dict(endpoint=node.address, token=(node.data / "tls/join-token").read_text().strip())
        publish(published / "invitation.json", json.dumps(invite).encode())
        # Check the proposed reservation against this issuer's own test order,
        # original subject, configured endpoints, known Node IDs and CA.
        receive(inbox / "ready", 1)
        raw = receive(inbox / "attempt.json")
        record = json.loads(raw)
        assert record["claim"] == claim("1")
        assert record["ownerNodeIdentity"] == f"nexus://zone/root/node/{old_id}"
        canonical = record["canonicalWorkspace"].removeprefix("\\\\?\\")
        assert os.path.normcase(canonical) == os.path.normcase(str(project))
        assert record["endpoint"] == "https://" + node.address
        ca = ssl.PEM_cert_to_DER_cert((node.data / "tls/ca.pem").read_text())
        assert record["caCertificateSha256"] == hashlib.sha256(ca).hexdigest()
        registered = cli([daemon, "--bind-addr", node.address, "auth", "list"], env=node.env)
        assert ("agent:" + claim("1")["actor"]).encode() in registered.split()
        output = private / "decision.sig"
        cli([daemon, "--data-dir", node.data, "endorse-enrollment-handoff",
             "--approved-reservation-sha256", hashlib.sha256(raw).hexdigest(),
             "--approved-destination", f"nexus://zone/root/node/{new_id}",
             "--output", output], receive(inbox / "destination.pem"))
        publish(published / "decision.sig", output.read_bytes())
        receive(inbox / "done", 1)
    finally:
        node.stop()


def use_desktop(scratch):
    assert not ctypes.windll.shell32.IsUserAnAdmin(), "ordinary account required"
    invitation = json.loads(receive(published / "invitation.json"))
    for name in ("ca-key.pem", "node-key.pem"):
        try:
            with (private / "founder/data/tls" / name).open("rb"):
                raise AssertionError("desktop opened the issuer's " + name)
        except PermissionError:
            pass
    data = scratch / "data"
    replacement = scratch / "next"
    retired = scratch / "retired"
    for path, node_id in ((data, old_id), (replacement, new_id)):
        path.mkdir()
        (path / ".node_id").write_bytes(node_id.to_bytes(8, "big"))
        cli([daemon, "enroll", invitation["endpoint"], invitation["token"]],
            env=os.environ | {"NEXUS_DATA_DIR": str(path),
                              "NEXUS_IDENTITY_DIR": str(scratch / (path.name + "-identity"))})
    original = scratch / "operator" / "original.json"
    active = original.with_name("active.json")

    def initialize(grant):
        cli([operator, "--initialize", "--grant", grant, "--data-dir", data,
             "--endpoint", "https://" + invitation["endpoint"], "--workspace-root", project])

    def invoke(grant, digit, *flags):
        return json.loads(cli([operator, "--grant", grant, *flags], json.dumps(claim(digit)).encode()))

    project.mkdir()
    initialize(original)
    receipt = invoke(original, "1")
    assert receipt["actor"] == claim("1")["actor"]
    state = Path(json.loads(original.read_bytes())["stateDirectory"])
    attempt = state / (receipt["actor"] + ".attempt.json")
    saved = state / (receipt["actor"] + ".result.json")
    historical = attempt.read_bytes(), saved.read_bytes()
    original_key = Path(receipt["credentialDirectory"]) / "agent-key.pem"
    inode = original_key.stat().st_ino
    data.rename(retired)
    replacement.rename(data)
    (retired / "agents").rename(data / "agents")
    initialize(active)
    assert invoke(active, "1", "--receipt-only")["outcome"] == "unknown"
    submit("destination.pem", (data / "tls/node.pem").read_bytes())
    submit("attempt.json", historical[0])
    submit("ready", b"1")
    publish(state / (receipt["actor"] + ".handoff.sig"), receive(published / "decision.sig"))
    assert invoke(active, "1", "--receipt-only") == receipt
    current = invoke(active, "2")
    assert current["actor"] == claim("2")["actor"]
    assert invoke(active, "2", "--receipt-only") == current
    assert (attempt.read_bytes(), saved.read_bytes()) == historical
    assert inode and original_key.stat().st_ino == inode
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
