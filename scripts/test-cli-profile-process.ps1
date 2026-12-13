# SPDX-License-Identifier: Apache-2.0

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not ($IsWindows -or $IsMacOS)) { throw 'Native CLI profile acceptance requires Windows or macOS' }
$scratchRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/')
$scratch = Join-Path $scratchRoot ('scoplen-cli-profiles-' + [guid]::NewGuid().ToString('N'))
$previousHelper = $env:SCOPLEN_CONFIG_GENERATE_HELPER
$passed = $false

function Check-LastExit([string]$description) {
    if ($LASTEXITCODE -ne 0) { throw "$description failed; process diagnostics retained locally" }
}

try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    & cargo build --locked -p scoplen-client-app --bin sssh *> (Join-Path $scratch 'helper-build.log')
    Check-LastExit 'Build actual console helper'
    $metadata = & cargo metadata --locked --no-deps --format-version 1 2> (Join-Path $scratch 'metadata.stderr')
    Check-LastExit 'Read Cargo target metadata'
    $target = ($metadata | ConvertFrom-Json).target_directory
    $suffix = if ($IsWindows) { '.exe' } else { '' }
    $env:SCOPLEN_CONFIG_GENERATE_HELPER = Join-Path $target "debug/sssh$suffix"
    if (-not (Test-Path -LiteralPath $env:SCOPLEN_CONFIG_GENERATE_HELPER -PathType Leaf)) {
        throw 'The built console helper is missing'
    }
    $test = 'personal_server::registration::install::tests::cli_process::actual_cli_selects_two_installed_personal_profiles_and_local_without_mutating_desktop'
    & cargo test --locked -p scoplen-client-core --lib $test -- --ignored --exact --test-threads=1 *> (Join-Path $scratch 'profile-test.log')
    Check-LastExit 'Actual Local and two-Personal helper journey'
    $result = Get-Content -LiteralPath (Join-Path $scratch 'profile-test.log') -Raw
    if ($result -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') {
        throw 'The exact CLI profile test did not execute successfully'
    }
    $passed = $true
    Write-Output 'Actual Local and two-Personal CLI processes passed native key, isolation and desktop coexistence checks.'
} finally {
    $env:SCOPLEN_CONFIG_GENERATE_HELPER = $previousHelper
    if ($passed) {
        $resolved = (Resolve-Path -LiteralPath $scratch).ProviderPath
        $folder = Get-Item -LiteralPath $resolved -Force
        if ([IO.Path]::GetDirectoryName($resolved) -ne $scratchRoot -or
            [IO.Path]::GetFileName($resolved) -notmatch '^scoplen-cli-profiles-[0-9a-f]{32}$' -or
            -not $folder.PSIsContainer -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Refusing cleanup outside the owned CLI test directory'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
