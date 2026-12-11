param([Parameter(Mandatory)][string]$BinaryDir)
$ErrorActionPreference = 'Stop'

$tool = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if ($tool) {
    $dumpbin = $tool.Source
} else {
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { 'x64' }
        'ARM64' { 'arm64' }
        default { throw "Unsupported Windows build architecture $env:PROCESSOR_ARCHITECTURE" }
    }
    $where = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $pattern = "VC\Tools\MSVC\**\bin\Host$arch\$arch\dumpbin.exe"
    $dumpbin = & $where -latest -products '*' -find $pattern | Select-Object -First 1
    if (!$dumpbin) { throw 'Run the release check from an MSVC developer prompt' }
}
foreach ($name in 'nexusd-cluster.exe', 'nexus-agent-enroll.exe') {
    $output = & $dumpbin /NOLOGO /DEPENDENTS (Join-Path $BinaryDir $name)
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect $name" }
    $imports = @($output | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[\w.-]+\.dll$' })
    if (!$imports.Count) { throw "Missing import table in $name" }
    $runtime = $imports -match '^(vcruntime|msvcp|concrt|ucrtbase|api-ms-win-crt-)'
    if ($runtime) { throw "$name requires the external C/C++ runtime: $($runtime -join ', ')" }
}
