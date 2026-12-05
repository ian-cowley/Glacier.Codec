<#
.SYNOPSIS
    Runs the full pre-push verification matrix for Glacier.Codec.
.DESCRIPTION
    Executes security scans, Release & standalone NuGet builds (with offline NuGetAudit
    fallback), PQC examples, all unit/torture/stress/adversarial tests across default SIMD,
    AVX-512-disabled, AES-disabled, and full scalar fallbacks, sequential dudect
    constant-time verification, GPU tests, Native AOT publishes (Glacier.Codec and
    Glacier.Codec.Gpu.Cli), DirectBenchmarkRunner --direct --strict, and Gpu.Cli bench.
#>
[CmdletBinding()]
param(
    [switch]$Offline,
    [switch]$SkipBenchmarks,
    [switch]$IncludeGpuTests,
    [switch]$QuickBench
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

$isWin = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)
$isLinux = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Linux)
$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$rid = if ($isWin) { "win-$arch" } elseif ($isLinux) { "linux-$arch" } else { "osx-$arch" }

$localCache = if ($isWin) { Join-Path $env:USERPROFILE '.nuget\packages' } else { Join-Path $env:HOME '.nuget/packages' }
$msbuildOfflineArgs = @('-p:NuGetAudit=false')
if ($Offline -and (Test-Path $localCache)) {
    $msbuildOfflineArgs += @('--source', $localCache)
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Host "`n=== $Label ===" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "Step '$Label' failed with exit code $LASTEXITCODE."
    }
}

try {
    if (Get-Command glacier -ErrorAction SilentlyContinue) {
        Invoke-Checked 'Security Scan (glacier security-check .)' {
            glacier security-check .
        }
    }

    $parentSecurityScript = Join-Path (Split-Path -Parent $repoRoot) 'scripts\security_check.py'
    if (Test-Path $parentSecurityScript) {
        Invoke-Checked 'Security Scan (scripts/security_check.py)' {
            python $parentSecurityScript $repoRoot
        }
    }

    Invoke-Checked 'Build Release (Glacier.Codec.slnx)' {
        $buildArgs = @('build', 'Glacier.Codec.slnx', '-c', 'Release')
        if ($Offline) { $buildArgs += $msbuildOfflineArgs }
        & dotnet @buildArgs
        if ($LASTEXITCODE -ne 0 -and -not $Offline) {
            Write-Warning "Online build failed (possibly offline NuGetAudit NU1900); retrying with -p:NuGetAudit=false..."
            & dotnet build Glacier.Codec.slnx -c Release -p:NuGetAudit=false
        }
    }

    Invoke-Checked 'Build Standalone NuGet Mode' {
        $nugetArgs = @('build', 'Glacier.Codec.slnx', '-c', 'Release', '-p:UseLocalProjectReferences=false', '--no-incremental')
        if ($Offline) { $nugetArgs += $msbuildOfflineArgs } else { $nugetArgs += '-p:NuGetAudit=false' }
        & dotnet @nugetArgs
    }

    Invoke-Checked 'Run PQC Examples Smoke Test' {
        dotnet run --project examples/Glacier.Codec.PqcExamples/Glacier.Codec.PqcExamples.csproj -c Release --no-build
    }

    Invoke-Checked 'Run Full Unit Tests (Default Hardware Intrinsics)' {
        dotnet test tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release --no-build --filter "Category!=ConstantTime"
    }

    $fallbackModes = @()
    if ($arch -eq 'x64') {
        $fallbackModes += @{ Name = 'AVX-512 Disabled'; EnvVar = 'DOTNET_EnableAVX512' }
    }
    $fallbackModes += @(
        @{ Name = 'AES/Crypto Disabled'; EnvVar = 'DOTNET_EnableAES' },
        @{ Name = 'Full Scalar';         EnvVar = 'DOTNET_EnableHWIntrinsic' }
    )

    foreach ($mode in $fallbackModes) {
        $prev = [Environment]::GetEnvironmentVariable($mode.EnvVar, 'Process')
        try {
            [Environment]::SetEnvironmentVariable($mode.EnvVar, '0', 'Process')
            Invoke-Checked "Run Full Unit Tests ($($mode.Name) Fallback)" {
                dotnet test tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release --no-build --filter "Category!=ConstantTime"
            }
        }
        finally {
            [Environment]::SetEnvironmentVariable($mode.EnvVar, $prev, 'Process')
        }
    }

    Invoke-Checked 'Run Constant-Time (dudect) Tests' {
        dotnet test tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release --no-build --filter "Category=ConstantTime" -- xunit.parallelizeTestCollections=false
    }

    Invoke-Checked 'Run Non-Hardware GPU Tests' {
        dotnet test tests/Glacier.Codec.Gpu.Tests/Glacier.Codec.Gpu.Tests.csproj -c Release --no-build --filter "Category!=Gpu"
    }

    if ($IncludeGpuTests) {
        Invoke-Checked 'Run Hardware GPU Tests' {
            dotnet test tests/Glacier.Codec.Gpu.Tests/Glacier.Codec.Gpu.Tests.csproj -c Release --no-build --filter "Category=Gpu"
        }
    }

    Invoke-Checked "Native AOT Publish Test (Glacier.Codec, $rid)" {
        $pubArgs = @('publish', 'src/Glacier.Codec/Glacier.Codec.csproj', '-c', 'Release', '-r', $rid, '/p:TreatWarningsAsErrors=true', '-p:NuGetAudit=false')
        if ($Offline -and (Test-Path $localCache)) { $pubArgs += @('--source', $localCache) }
        & dotnet @pubArgs
    }

    Invoke-Checked "Native AOT Publish Test (Glacier.Codec.Gpu.Cli, $rid)" {
        $pubArgs = @('publish', 'src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj', '-c', 'Release', '-r', $rid, '/p:TreatWarningsAsErrors=true', '-p:NuGetAudit=false')
        if ($Offline -and (Test-Path $localCache)) { $pubArgs += @('--source', $localCache) }
        & dotnet @pubArgs
    }

    if (-not $SkipBenchmarks) {
        Invoke-Checked 'DirectBenchmarkRunner (--direct --strict)' {
            $bArgs = @('run', '--project', 'benchmarks/Glacier.Codec.Benchmarks/Glacier.Codec.Benchmarks.csproj', '-c', 'Release', '--no-build', '--', '--direct', '--strict')
            if ($QuickBench) { $bArgs += '--quick' }
            & dotnet @bArgs
        }

        Invoke-Checked 'Glacier.Codec.Gpu.Cli bench' {
            dotnet run --project src/Glacier.Codec.Gpu.Cli/Glacier.Codec.Gpu.Cli.csproj -c Release --no-build -- bench
        }
    }

    Write-Host "`n[PASSED] Full Glacier.Codec pre-push verification matrix succeeded ($rid)." -ForegroundColor Green
}
finally {
    Pop-Location
}
