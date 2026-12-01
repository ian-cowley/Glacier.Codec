<#
.SYNOPSIS
    Runs the full local pre-push verification matrix for Glacier.Codec.
.DESCRIPTION
    Executes security scans, Release & standalone NuGet builds, PQC examples,
    all 1,537+ unit/torture/stress/adversarial tests across default SIMD,
    AVX-512-disabled, AES-disabled, and full scalar fallbacks, sequential
    dudect constant-time verification, non-hardware GPU tests, and Native AOT publish.
#>

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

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
    Invoke-Checked 'Security Scan (glacier security-check .)' {
        glacier security-check .
    }

    $parentSecurityScript = Join-Path (Split-Path -Parent $repoRoot) 'scripts\security_check.py'
    if (Test-Path $parentSecurityScript) {
        Invoke-Checked 'Security Scan (scripts/security_check.py)' {
            python $parentSecurityScript $repoRoot
        }
    }

    Invoke-Checked 'Build Release (Glacier.Codec.slnx)' {
        dotnet build Glacier.Codec.slnx -c Release
    }

    Invoke-Checked 'Build Standalone NuGet Mode' {
        dotnet build Glacier.Codec.slnx -c Release -p:UseLocalProjectReferences=false --no-incremental
    }

    Invoke-Checked 'Run PQC Examples Smoke Test' {
        dotnet run --project examples/Glacier.Codec.PqcExamples/Glacier.Codec.PqcExamples.csproj -c Release --no-build
    }

    Invoke-Checked 'Run Full Unit Tests (Default Hardware Intrinsics)' {
        dotnet test tests/Glacier.Codec.Tests/Glacier.Codec.Tests.csproj -c Release --no-build --filter "Category!=ConstantTime"
    }

    $fallbackModes = @(
        @{ Name = 'AVX-512 Disabled'; EnvVar = 'DOTNET_EnableAVX512' },
        @{ Name = 'AES-NI Disabled';  EnvVar = 'DOTNET_EnableAES' },
        @{ Name = 'Full Scalar';      EnvVar = 'DOTNET_EnableHWIntrinsic' }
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

    Invoke-Checked 'Native AOT Publish Test' {
        dotnet publish src/Glacier.Codec/Glacier.Codec.csproj -c Release -r win-x64 /p:TreatWarningsAsErrors=true
    }

    Write-Host "`n[PASSED] Full local Glacier.Codec pre-push verification matrix succeeded." -ForegroundColor Green
}
finally {
    Pop-Location
}
