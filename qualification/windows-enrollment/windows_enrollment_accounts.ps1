param([string]$Daemon, [string]$Operator, [string]$Previous,[string]$Box)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:NEXUS_QUALIFICATION_RUNNER -ne 'github-hosted') {
    throw 'Separate-account enrollment requires a disposable GitHub-hosted Windows runner.'
}

function Set-FixtureAccess([string[]]$Arguments) {
    & icacls.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the fixture permissions.' }
}

$id = [guid]::NewGuid().ToString('N')
$name = 'nx-' + $id.Substring(0, 14)
$root = Join-Path $env:ProgramFiles "Nexus-qualification-$id"
$python = (Get-Command python -CommandType Application | Select-Object -First 1).Source
$bin = Join-Path $root 'bin'
$issuer = Join-Path $root 'issuer'
$desktop = Join-Path $root 'desktop'
$published = Join-Path $root 'published'
$inbox = Join-Path $root 'inbox'
$worker = $null
$authority = $null
$account = $null
$serviceName = "NexusFixture$id"
$virtualAccount = "NT SERVICE\$serviceName"
$serviceCreated = $false
try {
    $password = ConvertTo-SecureString ("aA1!" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable enrollment test'
    $who = '*' + $account.SID.Value
    $operatorSid = '*' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $admins = '*S-1-5-32-544:(OI)(CI)(F)'
    $system = '*S-1-5-18:(OI)(CI)(F)'
    New-Item -ItemType Directory -Path $root | Out-Null
    Set-FixtureAccess @($root, '/inheritance:r', '/grant:r', $admins, $system,
        "${operatorSid}:(OI)(CI)(F)", "${who}:(OI)(CI)(RX)")
    New-Item -ItemType Directory -Path $bin,$issuer,$desktop,$published,$inbox | Out-Null
    Set-FixtureAccess @($issuer, '/inheritance:r', '/grant:r', $admins, $system, "${operatorSid}:(OI)(CI)(F)")
    Set-FixtureAccess @($desktop, '/grant:r', "${who}:(OI)(CI)(M)")
    $slots = @('destination.pem','ready','done','finished-0','finished-1','finished-2')
    $slots += 1..29 | ForEach-Object { "attempt-$_.json" }
    foreach ($slot in $slots) {
        $path = Join-Path $inbox $slot
        New-Item -ItemType File -Path $path | Out-Null
        Set-FixtureAccess @($path, '/grant', "${who}:(WD)")
    }
    Copy-Item -LiteralPath $Daemon -Destination (Join-Path $bin 'nexusd-cluster.exe')
    Copy-Item -LiteralPath $Operator -Destination (Join-Path $bin 'nexus-agent-enroll.exe')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../scripts/e2e/operator_agent_enrollment.py') -Destination $bin
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows_enrollment_accounts.py') -Destination $bin
    $prior = New-Item -ItemType Directory -Path (Join-Path $bin 'previous')
    foreach ($executable in 'nexusd-cluster.exe','nexus-agent-enroll.exe') {
        Copy-Item -LiteralPath (Join-Path $Previous $executable) -Destination $prior.FullName
    }
    Copy-Item -LiteralPath $Box -Destination (Join-Path $bin 'scode.exe')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows_box.py') -Destination $bin
    $wrapper = Join-Path $bin 'founder.exe'
    Copy-Item -LiteralPath 'box/WinSW-x64.exe' -Destination $wrapper
    if ((Get-FileHash $wrapper).Hash -ne '77bc980a0ad882ada588d7682ad4281fcdf4a540e6dd599e35d3a28d1f622448') { throw 'Unexpected service host' }
    $runtime = Join-Path $issuer runtime
    New-Item -ItemType Directory -Path $runtime | Out-Null
    $entryCmd = Join-Path $bin 'start-founder.cmd'
    @"
@echo off
set "SCODE_SERVICE_ROOT=$runtime\box-owner"
if not exist "%SCODE_SERVICE_ROOT%\run\local-box.json" exit /b 42
"$bin\scode.exe" service daemon
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $entryCmd -Encoding ascii
    @"
<service>
  <id>$serviceName</id>
  <name>$serviceName</name>
  <executable>$env:SystemRoot\System32\cmd.exe</executable>
  <arguments>/d /s /c ""$entryCmd""</arguments>
  <workingdirectory>$bin</workingdirectory>
  <logpath>$runtime</logpath>
  <log mode="roll"/>
</service>
"@ | Set-Content -LiteralPath (Join-Path $bin 'founder.xml') -Encoding utf8
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    & $sc create $serviceName binPath= ('"' + $wrapper + '"') obj= $virtualAccount start= auto | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Virtual service account registration failed' }
    $serviceCreated = $true
    $serviceSid = ([Security.Principal.NTAccount]::new($virtualAccount)).Translate([Security.Principal.SecurityIdentifier]).Value
    Set-FixtureAccess @($root, '/grant', ('*' + $serviceSid + ':(RX)'))
    Set-FixtureAccess @($bin, '/grant', ('*' + $serviceSid + ':(OI)(CI)(RX)'))
    Set-FixtureAccess @($issuer, '/grant', ('*' + $serviceSid + ':(RX)'))
    Set-FixtureAccess @($runtime, '/grant', ('*' + $serviceSid + ':(OI)(CI)(M)'))
    $definition = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($definition.StartName -ne $virtualAccount -or $definition.StartMode -ne 'Auto') { throw 'Unexpected startup identity' }
    $env:FIXTURE_FOUNDER_SERVICE = $serviceName
    $env:FIXTURE_FOUNDER_SID = $serviceSid
    $entry = Join-Path $bin 'windows_enrollment_accounts.py'
    $credential = [pscredential]::new("$env:COMPUTERNAME\$name",$password)
    $authority = Start-Process -PassThru -NoNewWindow -FilePath $python -WorkingDirectory $bin -ArgumentList "-E -s -B `"$entry`" issuer"
    $worker = Start-Process -PassThru -NoNewWindow -FilePath $python -WorkingDirectory $bin -Credential $credential -LoadUserProfile -ArgumentList "-E -s -B `"$entry`" desktop"
    if (-not $worker.WaitForExit(420000) -or $worker.ExitCode -ne 0) { throw 'Desktop enrollment qualification failed.' }
    if (-not $authority.WaitForExit(60000) -or $authority.ExitCode -ne 0) { throw 'Issuer qualification failed.' }
    Write-Output 'Verified 116 signed Stats from 29 founder-issued bundles in their original desktop paths. Each original receipt replayed under its own scoped endorsement after the account transition, protected cold restore, binary rollback and re-upgrade.'
} finally {
    if ($authority -and -not $authority.HasExited) {
        New-Item -ItemType File -Path (Join-Path $published 'abort') -Force | Out-Null
        if (-not $authority.WaitForExit(30000)) { $authority.Kill() }
    }
    if ($worker -and -not $worker.HasExited) { $worker.Kill(); $worker.WaitForExit() }
    if ($serviceCreated) {
        Stop-Service -Name $serviceName -ErrorAction SilentlyContinue
        & $sc delete $serviceName | Out-Null
    }
    if ($account) { Remove-LocalUser -SID $account.SID }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
