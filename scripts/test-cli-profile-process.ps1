# SPDX-License-Identifier: Apache-2.0

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not ($IsWindows -or $IsMacOS)) { throw 'Native CLI profile acceptance requires Windows or macOS' }
if ($IsMacOS -and $env:SCOPLEN_MACOS_TEST_KEYCHAIN -ne 'isolated') {
    throw 'Set SCOPLEN_MACOS_TEST_KEYCHAIN=isolated before testing on macOS.'
}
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
    $fixtures = & cargo metadata --locked --format-version 1 2> (Join-Path $scratch 'metadata.stderr') |
        node (Join-Path $PSScriptRoot 'engine-fixtures.mjs') | ConvertFrom-Json
    Check-LastExit 'Resolve the locked engine and Cargo target'
    $target = $fixtures.target
    $suffix = if ($IsWindows) { '.exe' } else { '' }
    $env:SCOPLEN_CONFIG_GENERATE_HELPER = Join-Path $target "debug/sssh$suffix"
    if (-not (Test-Path -LiteralPath $env:SCOPLEN_CONFIG_GENERATE_HELPER -PathType Leaf)) {
        throw 'The built console helper is missing'
    }
    $cases = [ordered]@{
        'first-connection' = 'connection::cli::first_use::standalone_first_connection'
        'profile' = 'personal_server::registration::install::tests::cli_process::actual_cli_selects_two_installed_personal_profiles_and_local_without_mutating_desktop'
    }
    foreach ($case in $cases.GetEnumerator()) {
        $log = Join-Path $scratch ($case.Key + '-test.log')
        & cargo test --locked --manifest-path $fixtures.manifest --target-dir $target --lib $case.Value `
            -- --ignored --exact --test-threads=1 *> $log
        Check-LastExit ('Bundled CLI ' + $case.Key)
        if ((Get-Content -LiteralPath $log -Raw) -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') {
            throw "The exact CLI $($case.Key) test did not execute successfully"
        }
    }
    $passed = $true
    Write-Output 'The bundled CLI passed first-connection, native key and profile isolation checks.'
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
