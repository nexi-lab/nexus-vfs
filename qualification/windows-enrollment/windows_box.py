"""Exercise the published SudoCode Box controls on disposable Windows identities."""
import hashlib
import json
import os
from pathlib import Path
import subprocess


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


class ManagedBox:
    def __init__(self, node, owner_root, scode, *, service=False):
        self.service = service
        self.node = node
        self.root = owner_root
        self.scode = scode
        self.profile = self.root / "run/local-box.json"
        self.home = Path(os.environ["USERPROFILE"])
        assert scode.is_relative_to(Path(__file__).resolve().parent)
        self.env = os.environ | dict(SCODE_SERVICE_ROOT=str(owner_root),
                                     XDG_CONFIG_HOME=str(self.home / "config"))
        self.managed = False

    def call(self, *args):
        result = subprocess.run([self.scode, *map(str, args)], capture_output=True, timeout=85,
                                env=self.env, cwd=self.home)
        if result.returncode:
            # Keep the synthetic enrollment and local discovery details out of CI logs.
            raise RuntimeError(f"scode {args[0]} failed: {result.returncode}")
        return json.loads(result.stdout)

    def connect(self):
        record = self.home / ".nexus/run/node.json"
        record.parent.mkdir(parents=True, exist_ok=True)
        agents = self.node.data / "agents"
        record.write_text(json.dumps(dict(version=1, endpoint=self.node.address,
                                          agents_dir=str(agents), role="founder", zone="sharedzone")))

    def start(self):
        node = self.node
        self.connect()
        declaration = dict(schemaVersion=1, boxEndpoint=node.address, binary=str(node.daemon),
                           binarySha256=digest(node.daemon), dataDir=str(node.data),
                           identityDir=str(node.root / "identity"), nodeId="71",
                           caSha256=digest(node.data / "tls/ca.pem"),
                           certificateSha256=digest(node.data / "tls/node.pem"),
                           localEndpoint=node.address, advertiseAddr=node.address,
                           bindAddr=node.address, hostname="nexus-node", serverName="nexus-node",
                           acceptEnrollments=True)
        self.root.mkdir(exist_ok=True)
        config = self.root / "declaration.json"
        config.write_text(json.dumps(declaration))
        if not self.profile.is_file():
            info = self.call("service", "register-local-box", "--config", config, "--owner-root", self.root)
            assert info["registered"] and not info["started"]
        else:
            # The stopped owner retains the persisted node and its exact public pins.
            old = json.loads(self.profile.read_bytes())
            assert all(old[k] == v for k,v in declaration.items() if k not in ("binary","binarySha256"))
            config.replace(self.profile)
        if self.service:
            self.start_service()
        row = self.call("setup", "--mode", "shared", "--output-format", "json")
        self.managed = True
        service = row["service"]
        assert service["managed"] and service["running"] and service["persistedNodeId"] == "71"
        assert service["binarySha256"] == declaration["binarySha256"]
        check = self.call("setup", "--check", "--output-format", "json")
        assert check["box"]["endpoint"] == node.address

    def start_service(self):
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"

        def ps(script):
            return subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", script],
                                  env=self.env, capture_output=True, text=True, timeout=85, check=True).stdout.strip()

        ps("""
            $ErrorActionPreference = 'Stop'
            $svc = Get-Service -Name $env:FIXTURE_FOUNDER_SERVICE
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
            Start-Service -InputObject $svc
        """)
        ownership = """
        $t=(Get-Date).AddSeconds(55)
        do {
            try {
                $row=Get-Content -Raw -LiteralPath (Join-Path $env:SCODE_SERVICE_ROOT 'run/service.json') -ErrorAction Stop | ConvertFrom-Json
                $pids=@([int]$row.supervisor_pid,[int]$row.nexus_pid)
                $matches=@(foreach ($n in $pids) {
                    $proc=Get-CimInstance Win32_Process -Filter "ProcessId=$n" -ErrorAction Stop
                    if ($proc) { (Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -ErrorAction Stop).Sid }
                })
                if ($matches.Count -eq 2 -and $matches[0] -eq $env:FIXTURE_FOUNDER_SID -and $matches[1] -eq $env:FIXTURE_FOUNDER_SID) {
                    'owned'; exit 0
                }
            } catch {}
            Start-Sleep -Milliseconds 400
        } while ((Get-Date) -lt $t)
        $svc=Get-CimInstance Win32_Service -Filter ("Name='" + $env:FIXTURE_FOUNDER_SERVICE + "'")
        Write-Output ('state=' + $svc.State + ' exit=' + $svc.ExitCode)
        """
        outcome = ps(ownership)
        if outcome != "owned":
            print("Fixture service:", outcome, flush=True)
            raise RuntimeError("The fixture service did not own the published Box")

    def stop(self):
        if self.managed:
            row = self.call("service", "stop-local-box", "--node-id", "71", "--binary-sha256",
                            digest(self.node.daemon), "--owner-root", self.root, "--acknowledge-shared-outage")
            assert row["stopped"]
            self.managed = False

    def retire_local_owner(self):
        assert not self.managed and self.profile.is_file()
        self.profile.rename(self.profile.with_suffix(".retired"))
        row = self.call("setup", "--mode", "shared", "--output-format", "json")
        assert row["service"] is None and row["box"]["endpoint"] == self.node.address
