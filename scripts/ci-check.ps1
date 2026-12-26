<#
.SYNOPSIS
    Fast, deterministic CI entrypoint for Glacier.Codec (shared by local clean-room runs and GitHub Actions).
.DESCRIPTION
    Builds Glacier.Codec.Tests and Glacier.Codec.Gpu.Tests in standalone Release mode
    (no sibling Glacier.Compute project references, no parent Directory.Packages.props)
    and executes the fast, deterministic CI smoke set:
      - E2E Tiers 1-4 (156 deterministic tests, zero allocation-counter or timing assertions)
      - Non-hardware GPU tests (7 tests)
    Pass -CleanRoom locally to mirror a constrained standalone GitHub Actions runner
    (isolated temp directory outside the monorepo + DOTNET_PROCESSOR_COUNT=2).
#>
[CmdletBinding()]
param(
    [switch]$CleanRoom
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot

if ($CleanRoom) {
    $tempBase = [System.IO.Path]::GetTempPath()
    $cleanDir = Join-Path $tempBase 'glacier-codec-ci-cleanroom'

    if (Test-Path $cleanDir) {
        Remove-Item -Path $cleanDir -Recurse -Force
    }

    $prevProcCount = $env:DOTNET_PROCESSOR_COUNT
    try {
        Write-Host "=== Preparing Clean-Room Mirror: $cleanDir ===" -ForegroundColor Cyan
        New-Item -ItemType Directory -Path $cleanDir -Force | Out-Null

        $excludeDirs = @(
            '.git',
            'bin',
            'obj',
            '.vs',
            'packages',
            'StrykerOutput',
            'fuzz-out',
            'fuzz-corpus',
            'fuzz-artifacts',
            '.tools'
        )
        $robocopyArgs = @($repoRoot, $cleanDir, '/E', '/NFL', '/NDL', '/NJH', '/NJS', '/NP', '/R:2', '/W:1', '/XD') + $excludeDirs
        & robocopy @robocopyArgs | Out-Null
        if ($LASTEXITCODE -ge 8) {
            throw "robocopy failed with exit code $LASTEXITCODE."
        }
        $global:LASTEXITCODE = 0

        $env:DOTNET_PROCESSOR_COUNT = '2'
        Write-Host "=== Running CI Check in Clean-Room (DOTNET_PROCESSOR_COUNT=2) ===" -ForegroundColor Cyan

        $childScript = Join-Path $cleanDir 'scripts\ci-check.ps1'
        $psExe = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell' }
        & $psExe -NoProfile -ExecutionPolicy Bypass -File $childScript
        if ($LASTEXITCODE -ne 0) {
            throw "Clean-room CI check failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        $env:DOTNET_PROCESSOR_COUNT = $prevProcCount
        if (Test-Path $cleanDir) {
            Remove-Item -Path $cleanDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return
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

Push-Location $repoRoot
try {
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_NOLOGO = '1'
    $env:CI = 'true'

    Invoke-Checked 'Build Glacier.Codec.Tests (Release, Standalone)' {
        dotnet build tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release -p:UseLocalProjectReferences=false -p:NuGetAudit=false
    }

    Invoke-Checked 'Build Glacier.Codec.Gpu.Tests (Release, Standalone)' {
        dotnet build tests/Glacier.Codec.Gpu.Tests/Glacier.Codec.Gpu.Tests.csproj -c Release -p:UseLocalProjectReferences=false -p:NuGetAudit=false
    }

    Invoke-Checked 'Run Deterministic E2E Smoke Suite (Tiers 1-4)' {
        dotnet test tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release --no-build --filter "FullyQualifiedName~E2E." --verbosity minimal
    }

    Invoke-Checked 'Run Non-Hardware GPU Tests' {
        dotnet test tests/Glacier.Codec.Gpu.Tests/Glacier.Codec.Gpu.Tests.csproj -c Release --no-build --filter "Category!=Gpu" --verbosity minimal
    }

    Write-Host "`n[PASSED] Deterministic CI build and smoke suite succeeded." -ForegroundColor Green
}
finally {
    Pop-Location
}
