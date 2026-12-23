<#
.SYNOPSIS
    Runs Glacier.Codec tests and benchmarks across non-production lab fleet machines via SSH.
.DESCRIPTION
    Packages Glacier.Codec (excluding bin/obj/.git) and dispatches builds, tests, and
    DirectBenchmarkRunner (--direct --strict --json) + Glacier.Codec.Gpu.Cli bench across
    non-production fleet targets: local, beast, minisforum64, and fedora200
    (SSH targets loaded from gitignored scripts/fleet.local.json; see scripts/fleet.example.json).
    NEVER targets non-allowlisted or production hosts; enforces strict target allowlist.
#>
[CmdletBinding()]
param(
    [string[]]$Targets = @('local', 'beast', 'minisforum64', 'fedora200'),
    [switch]$RunTests,
    [switch]$QuickBench,
    [string]$OutputDir = '',
    [string]$FleetConfig = $env:GLACIER_CODEC_FLEET_CONFIG
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path ([IO.Path]::GetTempPath()) 'glacier_fleet_results'
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$fleetCfgPath = if (-not [string]::IsNullOrWhiteSpace($FleetConfig)) {
    $FleetConfig
} elseif (Test-Path (Join-Path $PSScriptRoot 'fleet.local.json')) {
    Join-Path $PSScriptRoot 'fleet.local.json'
} else {
    Join-Path $HOME '.glacier\codec_fleet.local.json'
}

$fleetMap = @{}
if (Test-Path $fleetCfgPath) {
    $fleetObj = Get-Content $fleetCfgPath -Raw | ConvertFrom-Json
    foreach ($prop in $fleetObj.PSObject.Properties) {
        $fleetMap[$prop.Name] = @{ Ssh = [string]$prop.Value.Ssh; Os = [string]$prop.Value.Os }
    }
}

$forbiddenHosts = if ([string]::IsNullOrWhiteSpace($env:GLACIER_FORBIDDEN_HOSTS)) {
    @()
} else {
    $env:GLACIER_FORBIDDEN_HOSTS -split '[,;\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
}
$needRemoteCheck = @($Targets | Where-Object { $_ -ne 'local' })
if ($needRemoteCheck.Count -gt 0 -and $fleetMap.Count -eq 0) {
    throw "No remote fleet targets loaded from '$fleetCfgPath'. Copy scripts/fleet.example.json to scripts/fleet.local.json (gitignored), pass -FleetConfig, or pass -Targets local."
}
$allowedTargets = @('local') + @($fleetMap.Keys)

foreach ($t in $Targets) {
    foreach ($bad in $forbiddenHosts) {
        if ($t -like "*$bad*") {
            throw "SAFETY ABORT: '$t' references forbidden production host '$bad'."
        }
    }
    if ($allowedTargets -notcontains $t) {
        throw "SAFETY ABORT: Unknown target '$t'. Allowed targets: $($allowedTargets -join ', ')."
    }
}

function New-CleanSourceArchive {
    param([string]$ArchivePath)
    $stage = Join-Path ([IO.Path]::GetTempPath()) ("glacier_src_stage_" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        $dest = Join-Path $stage 'Glacier.Codec'
        $robocopyArgs = @(
            $repoRoot, $dest, '/E', '/NFL', '/NDL', '/NJH', '/NJS', '/NP',
            '/XD', 'bin', 'obj', '.git', '.vs', 'BenchmarkDotNet.Artifacts', 'packages', 'publish', 'TestResults'
        )
        & robocopy @robocopyArgs | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy staging failed with exit code $LASTEXITCODE." }

        if (Test-Path $ArchivePath) { Remove-Item $ArchivePath -Force }
        & tar -czf $ArchivePath -C $stage Glacier.Codec
        if ($LASTEXITCODE -ne 0) { throw "tar archive creation failed." }
    }
    finally {
        if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    }
}

$archivePath = Join-Path ([IO.Path]::GetTempPath()) 'glacier_codec_fleet.tar.gz'
$needRemote = $Targets | Where-Object { $_ -ne 'local' }
if ($needRemote.Count -gt 0) {
    Write-Host "Staging clean Glacier.Codec archive -> $archivePath" -ForegroundColor Cyan
    New-CleanSourceArchive -ArchivePath $archivePath
}

foreach ($target in $Targets) {
    Write-Host "`n==================== Fleet Target: $target ====================" -ForegroundColor Yellow
    $jsonOut = Join-Path $OutputDir "$target-bench.json"

    if ($target -eq 'local') {
        $benchArgs = @('run', '--project', (Join-Path $repoRoot 'benchmarks\Glacier.Codec.Benchmarks\Glacier.Codec.Benchmarks.csproj'), '-c', 'Release', '--', '--direct', '--strict', '--json', $jsonOut)
        if ($QuickBench) { $benchArgs += '--quick' }
        & dotnet @benchArgs
        if ($LASTEXITCODE -ne 0) { Write-Warning "local DirectBenchmarkRunner returned $LASTEXITCODE" }

        & dotnet run --project (Join-Path $repoRoot 'src\Glacier.Codec.Gpu.Cli\Glacier.Codec.Gpu.Cli.csproj') -c Release -- bench
        if ($RunTests) {
            & dotnet test (Join-Path $repoRoot 'tests\Glacier.Codec.Tests\Glacier.Codec.Tests.csproj') -c Release --no-build --filter "Category!=ConstantTime"
        }
        continue
    }

    if (-not $fleetMap.ContainsKey($target)) {
        throw "Unknown target '$target'. Allowed: local, beast, minisforum64, fedora200."
    }

    $cfg = $fleetMap[$target]
    $sshTarget = $cfg.Ssh
    $quickFlag = if ($QuickBench) { '--quick' } else { '' }

    if ($cfg.Os -eq 'linux') {
        $remoteDir = '/tmp/glacier_fleet_bench'
        & ssh -o BatchMode=yes -o ConnectTimeout=10 $sshTarget "rm -rf $remoteDir && mkdir -p $remoteDir"
        & scp -q $archivePath "${sshTarget}:${remoteDir}/src.tar.gz"
        $testCmd = if ($RunTests) { "dotnet test Glacier.Codec/tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release --no-build --filter 'Category!=ConstantTime' && " } else { '' }
        $cmd = "cd $remoteDir && tar -xzf src.tar.gz && dotnet build Glacier.Codec/Glacier.Codec.slnx -c Release -p:NuGetAudit=false && ${testCmd}dotnet run --project Glacier.Codec/benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj -c Release --no-build -- --direct --strict $quickFlag --json $remoteDir/bench.json"
        & ssh -o BatchMode=yes $sshTarget $cmd
        & scp -q "${sshTarget}:${remoteDir}/bench.json" $jsonOut 2>$null
        & ssh -o BatchMode=yes $sshTarget "rm -rf $remoteDir"
    }
    else {
        $remoteZipName = 'glacier_src.tar.gz'
        $psScript = @"
`$ErrorActionPreference = 'Stop'
`$work = Join-Path `$env:TEMP 'glacier_fleet_bench'
if (Test-Path `$work) { Remove-Item `$work -Recurse -Force }
New-Item -ItemType Directory -Force -Path `$work | Out-Null
"@
        $b64Prep = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($psScript))
        & ssh -o BatchMode=yes -o ConnectTimeout=10 $sshTarget "powershell -NoProfile -NonInteractive -EncodedCommand $b64Prep"
        & scp -q $archivePath "${sshTarget}:$remoteZipName"

        $remoteJson = "glacier_fleet_bench_$target.json"
        $psRun = @"
`$ErrorActionPreference = 'Stop'
`$work = Join-Path `$env:TEMP 'glacier_fleet_bench'
`$tgz = Join-Path `$HOME '$remoteZipName'
`$jsonDest = Join-Path `$HOME '$remoteJson'
& tar -xzf `$tgz -C `$work
Remove-Item `$tgz -Force
Push-Location (Join-Path `$work 'Glacier.Codec')
try {
    & dotnet build Glacier.Codec.slnx -c Release -p:NuGetAudit=false
    if (`$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE }
    if ('$RunTests' -eq 'True') {
        & dotnet test tests\Glacier.Codec.Tests\Glacier.Codec.Tests.csproj -c Release --no-build --filter "Category!=ConstantTime"
        if (`$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE }
    }
    & dotnet run --project benchmarks\Glacier.Codec.Benchmarks\Glacier.Codec.Benchmarks.csproj -c Release --no-build -- --direct --strict $quickFlag --json `$jsonDest
    if (`$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE }
    & dotnet run --project src\Glacier.Codec.Gpu.Cli\Glacier.Codec.Gpu.Cli.csproj -c Release --no-build -- bench
}
finally {
    Pop-Location
}
"@
        $b64Run = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($psRun))
        & ssh -o BatchMode=yes $sshTarget "powershell -NoProfile -NonInteractive -EncodedCommand $b64Run"
        if ($LASTEXITCODE -ne 0) { Write-Warning "$target remote run failed with exit code $LASTEXITCODE" }
        & scp -q "${sshTarget}:$remoteJson" $jsonOut 2>$null
        $psClean = "Remove-Item (Join-Path `$env:TEMP 'glacier_fleet_bench') -Recurse -Force -EA SilentlyContinue; Remove-Item (Join-Path `$HOME '$remoteJson') -Force -EA SilentlyContinue"
        $b64Clean = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($psClean))
        & ssh -o BatchMode=yes $sshTarget "powershell -NoProfile -NonInteractive -EncodedCommand $b64Clean"
    }
}

Write-Host "`nFleet benchmark run complete. JSON outputs saved in: $OutputDir" -ForegroundColor Green
