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
$serviceAccount = $null
$founderTask = "Nexus-qualification-$id"
$taskRegistered = $false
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
    $servicePassword = ConvertTo-SecureString ("aA1!" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $serviceAccount = New-LocalUser -Name ('nxs-' + $id.Substring(0,12)) -Password $servicePassword -Description 'Disposable founder service'
    $serviceSid = '*' + $serviceAccount.SID.Value
    Set-FixtureAccess @($root, '/grant', "${serviceSid}:(RX)")
    Set-FixtureAccess @($bin, '/grant', "${serviceSid}:(OI)(CI)(RX)")
    Set-FixtureAccess @($issuer, '/grant', "${serviceSid}:(OI)(CI)(M)")
    $entryCmd = Join-Path $bin 'start-founder.cmd'
    @"
@echo off
set "SCODE_SERVICE_ROOT=$issuer\box-owner"
if not exist "%SCODE_SERVICE_ROOT%\run\local-box.json" exit /b 42
"$bin\scode.exe" service daemon 1>"$issuer\startup.out" 2>"$issuer\startup.err"
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $entryCmd -Encoding ascii
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $action = New-ScheduledTaskAction -Execute $cmd -Argument ('/d /s /c ""' + $entryCmd + '""') -WorkingDirectory $bin
    $serviceCredential = [pscredential]::new(($env:COMPUTERNAME + '\' + $serviceAccount.Name), $servicePassword)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    & (Join-Path $env:SystemRoot 'System32\wevtutil.exe') sl 'Microsoft-Windows-TaskScheduler/Operational' /e:true
    if ($LASTEXITCODE -ne 0) { throw 'Task Scheduler diagnostics unavailable on disposable runner' }
    Register-ScheduledTask -TaskName $founderTask -Action $action -User $serviceCredential.UserName -Password $serviceCredential.GetNetworkCredential().Password -RunLevel Limited -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings | Out-Null
    $taskRegistered = $true
    $env:FIXTURE_FOUNDER_TASK = $founderTask
    $env:FIXTURE_FOUNDER_SID = $serviceAccount.SID.Value
    $entry = Join-Path $bin 'windows_enrollment_accounts.py'
    $credential = [pscredential]::new("$env:COMPUTERNAME\$name",$password)
    $authority = Start-Process -PassThru -NoNewWindow -FilePath $python -WorkingDirectory $bin -ArgumentList "-E -s -B `"$entry`" issuer"
    $worker = Start-Process -PassThru -NoNewWindow -FilePath $python -WorkingDirectory $bin -Credential $credential -LoadUserProfile -ArgumentList "-E -s -B `"$entry`" desktop"
    if (-not $worker.WaitForExit(420000) -or $worker.ExitCode -ne 0) { throw 'Desktop enrollment qualification failed.' }
    if (-not $authority.WaitForExit(60000) -or $authority.ExitCode -ne 0) { throw 'Issuer qualification failed.' }
    Write-Output 'Verified 116 signed Stats from 29 founder-issued bundles in their original desktop paths. Each original receipt replayed under its own scoped endorsement after the account transition, protected cold restore, binary rollback and re-upgrade.'
} finally {
    if ($taskRegistered) {
        $history = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';StartTime=(Get-Date).AddMinutes(-12)} -ErrorAction SilentlyContinue
        foreach ($item in $history) {
            $xml = [xml]$item.ToXml()
            $fields = @($xml.Event.EventData.Data)
            if ($fields | Where-Object { $_.'#text' -eq ('\' + $founderTask) }) {
                $codes = @($fields | Where-Object {$_.Name -in 'ErrorValue','ResultCode','ErrorCode'} | ForEach-Object { $_.'#text' })
                Write-Host ('Founder scheduler event {0} result {1}' -f $item.Id, ($codes -join ','))
            }
        }
    }
    if ($authority -and -not $authority.HasExited) {
        New-Item -ItemType File -Path (Join-Path $published 'abort') -Force | Out-Null
        if (-not $authority.WaitForExit(30000)) { $authority.Kill() }
    }
    if ($worker -and -not $worker.HasExited) { $worker.Kill(); $worker.WaitForExit() }
    if ($taskRegistered) {
        Stop-ScheduledTask -TaskName $founderTask
        Unregister-ScheduledTask -TaskName $founderTask -Confirm:$false
    }
    if ($serviceAccount) { Remove-LocalUser -SID $serviceAccount.SID }
    if ($account) { Remove-LocalUser -SID $account.SID }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
