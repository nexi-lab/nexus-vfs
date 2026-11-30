"""One private real mTLS journey for Cargo and optimized Windows artifacts.

Only this process's temporary Nodes are stopped. Receipts/logs survive; their
private keys and databases are removed on either outcome. No installed Node is
contacted.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import time


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def port_pair(taken):
    # Stay below the ephemeral band, including the enrollment neighbour.
    for offset in range(12000):
        port = 20000 + (os.getpid() * 37 + offset) % 11999
        if {port, port + 1} & taken:
            continue
        with socket.socket() as first, socket.socket() as second:
            try:
                first.bind(("127.0.0.1", port))
                second.bind(("127.0.0.1", port + 1))
            except OSError:
                continue
            taken.update({port, port + 1})
            return port
    raise RuntimeError("No private test port pair available")


def node_id(data):
    return int.from_bytes((data / ".node_id").read_bytes(), "big")


class Node:
    """One private daemon and its data directory; never another process."""

    def __init__(self, journey, name, cluster):
        self.daemon = journey.daemon
        self.root = journey.root / name
        self.data = self.root / "data"
        self.address = f"127.0.0.1:{port_pair(journey.taken)}"
        self.log = journey.output / f"{name}.log"
        self.process = None
        self.log_file = None
        # Do not inherit an operator's Node discovery/configuration or bypass.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
        self.env.update(
            NEXUS_DATA_DIR=str(self.data),
            NEXUS_IDENTITY_DIR=str(self.root / "identity"),
            NEXUS_ADVERTISE_ADDR=self.address,
            NEXUS_CLUSTER_INIT=cluster,
            NEXUS_CLUSTER_INIT_MOUNTS=f"/agents={cluster}",
            NEXUS_ACCEPT_ENROLLMENTS="true",
            RUST_LOG="info,h2=warn,hyper=warn,tower=warn,tonic=warn",
            NO_COLOR="1",
        )

    def start(self):
        offset = self.log.stat().st_size if self.log.exists() else 0
        self.log_file = self.log.open("ab")
        self.process = subprocess.Popen(
            [str(self.daemon), "--bind-addr", self.address], env=self.env,
            stdout=self.log_file, stderr=subprocess.STDOUT,
        )
        for needle in ["CA holder armed MintAgent RPC", "node-enrollment listener up",
                       "Static topology applied"]:
            deadline = time.monotonic() + 120
            while True:
                text = self.log.read_bytes()[offset:].decode("utf-8", errors="replace")
                text = re.sub(r"\x1b\[[0-9;]*m", "", text)
                if needle in text:
                    break
                if self.process.poll() is not None:
                    raise RuntimeError(f"Owned Node exited before {needle}: {text[-6000:]}")
                if time.monotonic() > deadline:
                    raise TimeoutError(f"Owned Node readiness: {needle}: {text[-6000:]}")
                time.sleep(0.05)

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=10)
            self.process = None
        if self.log_file:
            self.log_file.close()
            self.log_file = None

    def cli(self, label, output, *args, data=None):
        """Run one offline daemon subcommand against `data` (default: own)."""
        env = self.env | {"NEXUS_DATA_DIR": str(data or self.data)}
        if data is not None:
            env["NEXUS_IDENTITY_DIR"] = str(Path(data).parent / "identity")
        result = subprocess.run([str(self.daemon), *args], env=env, capture_output=True, timeout=60)
        (output / f"{label}.stdout.log").write_bytes(result.stdout)
        (output / f"{label}.stderr.log").write_bytes(result.stderr)
        return result

    def doctor(self, label, output, data=None):
        target = str(data or self.data)
        result = self.cli(label, output, "doctor", "--data-dir", target, data=data)
        return result.returncode, result.stdout.decode("utf-8", errors="replace")

    def enroll(self, label, output, data):
        """Have this Node, as CA holder, (re-)issue `data`'s certificate."""
        token = (self.data / "tls" / "join-token").read_text(encoding="utf-8").strip()
        result = self.cli(label, output, "enroll", self.address, token, data=data)
        assert result.returncode == 0, (label, result.stderr.decode(errors="replace"))


class Journey:
    def __init__(self, args):
        self.daemon = args.daemon.resolve(strict=True)
        self.operator = args.operator.resolve(strict=True)
        self.output = args.output.resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self.root = self.output / "owned-node"
        self.root.mkdir()  # Never reuse an earlier attempt's private state.
        self.taken = set()
        self.node = Node(self, "founder", "sharedzone")
        self.nodes = [self.node]
        self.data = self.node.data
        self.workspace = self.root / "project"
        self.workspace.mkdir()
        self.grant = self.root / "grant.json"
        self.proof = {
            "success": False, "stage": "prepared", "realMintAgentRpc": False,
            "daemonSha256": digest(self.daemon),
            "operatorSha256": digest(self.operator), "runnerSha256": digest(__file__),
            "platform": os.name, "endpoint": f"https://{self.node.address}",
        }
        repository = Path(__file__).resolve().parents[2]
        self.proof["sourceCommit"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repository, text=True).strip()

    def request(self, label, claim, grant=None, *, recover=False, receipt_only=False):
        args = [str(self.operator), "--grant", str(grant or self.grant)]
        if recover:
            args.append("--recover-unissued")
        if receipt_only:
            args.append("--receipt-only")
        result = subprocess.run(
            args,
            input=json.dumps(claim).encode(), capture_output=True, env=self.node.env, timeout=30,
        )
        (self.output / f"{label}.stdout.json").write_bytes(result.stdout)
        (self.output / f"{label}.stderr.log").write_bytes(result.stderr)
        assert result.returncode == 0, (label, result.stderr.decode(errors="replace"))
        return json.loads(result.stdout)

    def claim(self, actor, operation, workspace=None, frontend="codex"):
        return {"version": 1, "actor": f"{frontend}-" + actor * 32,
                "operationId": f"00000000-0000-4000-8000-00000000000{operation}",
                "threadId": f"10000000-0000-4000-8000-00000000000{actor}",
                "workspace": str(workspace or self.workspace)}

    def variant(self, name, policy, **changes):
        """A grant file differing from the initialized one only in `changes`."""
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(policy | changes), encoding="utf-8")
        return path

    def refused(self, label, claim, grant, detail):
        response = self.request(label, claim, grant)
        assert response == {"outcome": "not_submitted", "detail": detail}, (label, response)

    def reconcile_reserved(self, state, first, receipt):
        """Use a leaf-pinned reservation left before the original RPC was sent."""
        claim = self.claim("9", "9")
        pending = state / (claim["actor"] + ".attempt.json")
        assert self.request("no-original-reservation", claim, recover=True)["outcome"] == "unknown"
        assert self.request("absent-receipt-only", claim, receipt_only=True)["outcome"] == "unknown"
        assert not pending.exists()
        first_file = state / (first["actor"] + ".attempt.json")
        template = json.loads(first_file.read_text(encoding="utf-8"))
        cert = ssl.PEM_cert_to_DER_cert((self.data / "tls/node.pem").read_text(encoding="ascii"))
        legacy = dict(template, ownerCertificateSha256=hashlib.sha256(cert).hexdigest())
        del legacy["ownerNodeIdentity"]
        # Existing receipts still replay after upgrading the client, including offline.
        first_file.write_text(json.dumps(legacy), encoding="utf-8")
        self.node.stop()
        assert self.request("legacy-receipt-offline", first) == receipt
        self.node.start()
        legacy["claim"] = claim
        pending.write_text(json.dumps(legacy | {"ownerCertificateSha256": "0" * 64}), encoding="utf-8")
        mismatch = self.request("different-original-leaf", claim, recover=True)
        assert mismatch["outcome"] == "unknown" and "different Node certificate" in mismatch["detail"], mismatch
        pending.write_text(json.dumps(legacy), encoding="utf-8")
        original = pending.read_bytes()
        self.node.stop()
        assert self.request("recover-offline", claim, recover=True)["outcome"] == "unknown"
        self.node.start()
        assert self.request("still-ordinary-unknown", claim)["outcome"] == "unknown"
        assert self.request("different-recovery-operation", self.claim("9", "8"), recover=True)["outcome"] == "unknown"
        bundle = self.data / "agents" / claim["actor"]
        assert not bundle.exists()
        partial = state / (claim["actor"] + ".result.json")
        partial.write_text("{", encoding="utf-8")
        assert self.request("partial-receipt", claim, recover=True)["outcome"] == "unknown"
        assert partial.read_text(encoding="utf-8") == "{" and not bundle.exists()
        partial.unlink()
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(self.request, f"explicit-recovery-{i}", claim, recover=True) for i in range(2)]
            responses = [job.result() for job in jobs]
        assert any(x.get("actor") == claim["actor"] for x in responses), responses
        selected = self.request("settled-ordinary-replay", claim)
        assert selected["operationId"] == claim["operationId"] and Path(selected["credentialDirectory"]).samefile(bundle)
        assert all(x == selected or x.get("outcome") == "unknown" for x in responses)
        key = digest(bundle / "agent-key.pem")
        assert self.request("settled-explicit-replay", claim, recover=True) == selected
        assert self.request("settled-receipt-only", claim, receipt_only=True) == selected
        assert digest(bundle / "agent-key.pem") == key and pending.read_bytes() == original
        self.proof.update(legacyReceiptOffline=True, concurrentExplicitRecovery=True)

    def issuer_handoff(self, state, member, foreign_leaf):
        """Recover a real pre-submission reservation on a different enrolled Node."""
        claim = self.claim("7", "8")
        actor = claim["actor"]
        # A pre-existing local bundle stops submit after reservation, before MintAgent.
        obstruction = self.data / "agents" / actor
        obstruction.mkdir()
        refused = self.request("original-write-stopped-before-mint", claim)
        assert refused["outcome"] == "unknown" and "credential path already exists" in refused["detail"]
        obstruction.rmdir()
        reservation = state / (actor + ".attempt.json")
        approved_digest = digest(reservation)
        grant = self.root / "replacement-grant.json"
        subprocess.run([str(self.operator), "--initialize", "--grant", str(grant),
                        "--data-dir", str(member), "--endpoint", f"https://{self.node.address}",
                        "--workspace-root", str(self.workspace)], env=self.node.env, check=True,
                       capture_output=True, timeout=30)
        destination = json.loads(grant.read_bytes())["ownerNodeIdentity"]
        assert self.request("handoff-required", claim, grant, recover=True)["outcome"] == "unknown"
        cert = (member / "tls/node.pem").read_bytes()
        output = self.root / "admin-decision.sig"

        def endorse(leaf, target=destination, approved=approved_digest, signer=None, export=output):
            return subprocess.run([str(self.daemon), "endorse-enrollment-handoff",
                "--approved-reservation-sha256", approved, "--approved-destination", target,
                "--output", str(export)], env=self.node.env | {"NEXUS_DATA_DIR": str(signer or self.data)},
                input=leaf, capture_output=True, timeout=20)

        self.node.stop()
        agent_leaf = (self.data / "agents" / ("codex-" + "b" * 32) / "agent.pem").read_bytes()
        for result in (endorse(cert, target="nexus://zone/root/node/0"), endorse(foreign_leaf), endorse(agent_leaf),
                       endorse(cert, approved="invalid"), endorse(cert, signer=member)):
            assert result.returncode != 0 and not output.exists()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(endorse, [cert, cert]))
        assert all(p.returncode == 0 for p in results), [p.stderr for p in results]
        decision = output.read_bytes()
        assert 0 < len(decision) <= 72
        assert endorse(cert, approved="0" * 64).returncode != 0
        assert endorse(cert).returncode == 0 and decision == output.read_bytes()
        other = state / (self.claim("b", "2")["actor"] + ".attempt.json")
        other_decision = self.root / "other-decision.sig"
        assert endorse(cert, approved=digest(other), export=other_decision).returncode == 0
        installed = state / (actor + ".handoff.sig")
        shutil.copyfile(other_decision, installed)
        self.node.start()
        assert self.request("valid-signature-for-another-reservation", claim, grant, recover=True)["outcome"] == "unknown"
        assert not (state / (actor + ".result.json")).exists()
        shutil.copyfile(output, installed)
        assert self.request("approved-handoff-different-operation", self.claim("7", "6"),
                            grant, recover=True)["outcome"] == "unknown"
        assert not (state / (actor + ".result.json")).exists()
        receipt = self.request("approved-recovery-on-replacement-node", claim, grant, recover=True)
        assert receipt["actor"] == actor and receipt["operationId"] == claim["operationId"]
        assert Path(receipt["credentialDirectory"]).samefile(member / "agents" / actor)
        self.node.stop()
        key = Path(receipt["credentialDirectory"]) / "agent-key.pem"
        saved = key.with_suffix(".saved")
        key.rename(saved)
        try:
            shutil.copyfile(self.data / "agents" / ("codex-" + "b" * 32) / "agent-key.pem", key)
            mismatched = self.request("mismatched-restored-key", claim, grant, receipt_only=True)
            assert mismatched["outcome"] == "unknown" and "certificate and key differ" in mismatched["detail"]
        finally:
            os.replace(saved, key)
        assert self.request("approved-offline-replay", claim, grant, receipt_only=True) == receipt
        assert digest(reservation) == approved_digest and output.read_bytes() == decision
        self.node.start()
        self.proof.update(issuerApprovedOriginalForNewNode=True, concurrentOfflineEndorsement=True,
                          mismatchedRestoredKeyRefusedOffline=True,
                          foreignCertificateAndOrdinaryNodeRefused=True)

    def run(self):
        self.node.start()
        identity = f"nexus://zone/root/node/{node_id(self.data)}"
        self.proof["stage"] = "initialize"
        initialized = subprocess.run(
            [str(self.operator), "--initialize", "--grant", str(self.grant),
             "--data-dir", str(self.data), "--endpoint", f"https://{self.node.address}",
             "--workspace-root", str(self.workspace)],
            env=self.node.env, capture_output=True, timeout=30,
        )
        assert initialized.returncode == 0, initialized.stderr.decode(errors="replace")
        prepared = json.loads(initialized.stdout)
        assert prepared["issued"] is False and prepared["ownerNodeIdentity"] == identity, prepared
        policy = json.loads(self.grant.read_text(encoding="utf-8"))
        assert policy["ownerNodeIdentity"] == identity, policy
        state = Path(policy["stateDirectory"])
        assert not state.exists(), "Preparation must perform no issuance"

        self.proof["stage"] = "preflight refusals"
        assert self.request("outside", self.claim("a", "1", self.root))["outcome"] == "not_submitted"
        assert self.request("forged-owner", self.claim("a", "1") | {"owner": "another-owner"})["outcome"] == "not_submitted"
        assert self.request("unknown-frontend", self.claim("a", "1", frontend="agent"))["outcome"] == "not_submitted"
        uppercase = self.claim("a", "1", frontend="claude") | {"actor": "claude-" + "A" * 32}
        assert self.request("uppercase-actor", uppercase)["outcome"] == "not_submitted"
        bad_slug = self.claim("a", "1") | {"actor": "codex-Bad_slug-0123abcd"}
        assert self.request("malformed-slug-actor", bad_slug)["outcome"] == "not_submitted"
        assert not state.exists(), "Local refusals must not reserve an operation"

        self.proof["stage"] = "mint and exact replay"
        first = self.claim("a", "1")
        receipt = self.request("mint", first)
        assert receipt["actor"] == first["actor"], receipt
        self.proof["realMintAgentRpc"] = True
        credential = Path(receipt["credentialDirectory"])
        original = {name: (credential / name).read_bytes() for name in ["agent.pem", "agent-key.pem"]}
        assert self.request("replay", first) == receipt
        assert all((credential / name).read_bytes() == value for name, value in original.items())
        assert self.request("different-operation", self.claim("a", "2"))["outcome"] == "unknown"
        self.reconcile_reserved(state, first, receipt)
        if os.name == "posix":
            assert self.grant.stat().st_mode & 0o777 == 0o600
            assert (credential / "agent-key.pem").stat().st_mode & 0o777 == 0o600

        self.proof["stage"] = "concurrent operation"
        racing = self.claim("b", "2")
        with ThreadPoolExecutor(max_workers=2) as pool:
            contenders = [pool.submit(self.request, f"race-{i}", racing) for i in range(2)]
            responses = [future.result() for future in contenders]
        assert any(response.get("actor") == racing["actor"] for response in responses)
        selected = self.request("race-replay", racing)
        assert all(response == selected or response.get("outcome") == "unknown" for response in responses)

        self.proof["stage"] = "Claude Code actor"
        claude = self.claim("d", "4", frontend="claude")
        claude_receipt = self.request("claude-mint", claude)
        assert claude_receipt["actor"] == claude["actor"], claude_receipt
        assert self.request("claude-replay", claude) == claude_receipt
        assert (Path(claude_receipt["credentialDirectory"]) / "agent.pem").is_file()

        self.proof["stage"] = "readable workspace actor"
        readable = self.claim("e", "5") | {"actor": "codex-workspace-0123abcd"}
        readable_receipt = self.request("readable-mint", readable)
        assert readable_receipt["actor"] == readable["actor"], readable_receipt
        assert self.request("readable-replay", readable) == readable_receipt
        assert (Path(readable_receipt["credentialDirectory"]) / "agent.pem").is_file()

        self.proof["stage"] = "unreachable issuer is not submitted"
        self.node.stop()
        retried = self.claim("c", "3")
        down = self.request("node-down", retried)
        assert down["outcome"] == "not_submitted" and "connect" in down["detail"], down
        assert not (state / (retried["actor"] + ".attempt.json")).exists(), "Nothing was reserved"
        assert not (self.data / "agents" / retried["actor"]).exists()
        self.node.start()
        recovered = self.request("node-up", retried)
        assert recovered["actor"] == retried["actor"], recovered
        assert self.request("node-up-replay", retried) == recovered

        self.proof["stage"] = "refusal after reservation is Unknown across Node restart"
        # Another state directory has no record of this already-claimed actor,
        # and its lost bundle no longer blocks the request: the issuer refuses it.
        elsewhere = self.variant("elsewhere", policy, stateDirectory=str(self.root / "elsewhere"))
        shutil.rmtree(credential)
        uncertain = self.request("refused-after-reservation", first, elsewhere)
        assert uncertain["outcome"] == "unknown" and "refusal" in uncertain["detail"], uncertain
        pending = self.root / "elsewhere" / (first["actor"] + ".attempt.json")
        attempt = pending.read_bytes()
        self.node.stop()
        # The founder's bootstrap certificate names its host in the CN.
        numeric_cn = f"CN=nexus-zone-root-node-{node_id(self.data)}\n"
        code, report = self.node.doctor("doctor-founder-bootstrap", self.output)
        assert code == 0 and f"names       = {identity}\n" in report, report
        assert numeric_cn not in report, report
        self.node.start()
        assert self.request("unknown-after-restart", first, elsewhere)["outcome"] == "unknown"
        held = self.request("held-name-explicit-recovery", first, elsewhere, recover=True)
        assert held["outcome"] == "unknown" and "issuer already records" in held["detail"], held
        assert pending.read_bytes() == attempt, "Recovery must retain the original operation"
        assert not credential.exists(), "No offline mint or second RPC"

        self.proof["stage"] = "renewed certificate keeps the grant"
        before = (self.data / "tls" / "node.pem").read_bytes()
        self.node.enroll("renew-founder", self.output, self.data)
        assert (self.data / "tls" / "node.pem").read_bytes() != before, "enroll re-issued the leaf"
        self.node.stop()
        self.node.start()  # Serve and present the renewed certificate.
        renewed = self.claim("e", "5")
        renewed_receipt = self.request("mint-after-renewal", renewed)
        assert renewed_receipt["actor"] == renewed["actor"], renewed_receipt

        self.proof["stage"] = "the daemon renews itself and keeps the grant without a restart"
        before = (self.data / "tls" / "node.pem").read_bytes()
        result = self.node.cli("renew-certificate", self.output, "renew-certificate")
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        assert (self.data / "tls" / "node.pem").read_bytes() != before, "the daemon renewed"
        hot = self.claim("1", "7")
        hot_receipt = self.request("mint-after-live-renewal", hot)
        assert hot_receipt["actor"] == hot["actor"], hot_receipt

        self.proof["stage"] = "grant refuses another Node of the cluster"
        member = self.root / "member" / "data"
        self.node.enroll("enroll-member", self.output, member)
        assert node_id(member) != node_id(self.data)
        other_node = self.variant("other-node", policy, nodeDataDirectory=str(member))
        self.refused("other-node", self.claim("f", "6"), other_node, "operator Node identity changed")

        self.proof["stage"] = "grant refuses another cluster's CA for the same Node ID"
        foreign = Node(self, "foreign", "foreignzone")
        self.nodes.append(foreign)
        foreign.data.mkdir(parents=True)
        shutil.copyfile(self.data / ".node_id", foreign.data / ".node_id")
        foreign.start()  # Founds its own cluster and certifies the same Node ID.
        foreign.stop()
        code, report = self.node.doctor("doctor-foreign", self.output, foreign.data)
        assert code == 0 and f"names       = {identity}\n" in report, report
        other_ca = self.variant("other-ca", policy, nodeDataDirectory=str(foreign.data))
        self.refused("other-ca", self.claim("f", "6"), other_ca, "operator cluster CA changed")
        assert not (state / (self.claim("f", "6")["actor"] + ".attempt.json")).exists()

        self.proof["stage"] = "issuer-approved enrollment transfer"
        self.issuer_handoff(state, member, (foreign.data / "tls/node.pem").read_bytes())

        self.proof["stage"] = "doctor diagnoses a certificate naming another Node"
        (member / ".node_id").write_bytes(secrets.token_bytes(8))
        code, report = self.node.doctor("doctor-mismatch", self.output, member)
        assert code == 2 and "ALARM  NODE_ID_MISMATCH" in report and "nexusd-cluster enroll" in report, report
        self.node.enroll("re-enroll-member", self.output, member)
        code, report = self.node.doctor("doctor-re-enrolled", self.output, member)
        assert code == 0 and f"node_id     = {node_id(member)}\n" in report, report
        self.node.stop()
        # The renewed certificate names the Node ID in the CN; same identity.
        code, report = self.node.doctor("doctor-founder-renewed", self.output)
        assert code == 0 and f"names       = {identity}\n" in report, report
        assert numeric_cn in report, report

        self.proof.update(success=True, stage="complete", exactReceiptReplay=True,
                          concurrentOneOperation=True, claudeActorMinted=True,
                          unreachableIssuerNotSubmitted=True, unknownNeverResubmitted=True,
                          localRefusalsDoNotReserve=True, renewedCertificateKeepsGrant=True,
                          liveRenewalKeepsGrant=True,
                          anotherNodeRefused=True, anotherClusterCaRefused=True,
                          doctorDiagnosesNodeIdMismatch=True)

    def finish(self):
        for node in self.nodes:
            node.stop()
        shutil.rmtree(self.root)
        self.proof["ownedNodeStopped"] = True
        self.proof["privateKeysRemoved"] = True
        (self.output / "receipt.json").write_text(json.dumps(self.proof, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(self.proof), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--operator", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    journey = Journey(parser.parse_args())
    try:
        journey.run()
    finally:
        journey.finish()


if __name__ == "__main__":
    main()
