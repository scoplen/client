# SPDX-License-Identifier: Apache-2.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$scratchRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/')
$scratch = Join-Path $scratchRoot ('scoplen-recent-' + [Guid]::NewGuid().ToString('N'))
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
$container = $null

function Check-Exit([string]$operation) {
    if ($LASTEXITCODE -ne 0) { throw "$operation failed (exit $LASTEXITCODE)" }
}

function Run-Inspection([string]$mode) {
    & $smoke $scratch $mode
    Check-Exit "$mode history check"
}

function Start-Shell([string]$mode) {
    $options = [Diagnostics.ProcessStartInfo]::new($smoke)
    $options.UseShellExecute = $false
    $options.CreateNoWindow = $true
    $options.ArgumentList.Add($scratch)
    $options.ArgumentList.Add($mode)
    $process = [Diagnostics.Process]::Start($options)
    $processes.Add($process)
    $signal = Join-Path $scratch "$mode.ready"
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($process.HasExited) { throw "$mode exited before its shell checkpoint" }
        if ((Test-Path -LiteralPath $signal) -and (Get-Item -LiteralPath $signal).Length -eq 36) {
            return $process
        }
        Start-Sleep -Milliseconds 50
    }
    throw "$mode did not reach its shell checkpoint"
}

try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    & cargo build --locked -p scoplen-client-core --example ssh_recent_recovery_smoke *> (Join-Path $scratch 'build.log')
    if ($LASTEXITCODE -ne 0) {
        Get-Content -LiteralPath (Join-Path $scratch 'build.log') -Tail 25
        throw 'Build recent-recovery fixture failed'
    }
    $metadata = & cargo metadata --locked --format-version 1 --no-deps | ConvertFrom-Json
    Check-Exit 'Read configured target directory'
    $suffix = if ($IsWindows) { '.exe' } else { '' }
    $smoke = Join-Path $metadata.target_directory "debug/examples/ssh_recent_recovery_smoke$suffix"
    $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    [IO.File]::WriteAllText((Join-Path $scratch 'password'), $password)
    [IO.File]::WriteAllBytes((Join-Path $scratch 'store-key'), [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $fixtureEnv = Join-Path $scratch 'fixture.env'
    [IO.File]::WriteAllText($fixtureEnv, "USER_PASSWORD=$password")
    $id = & docker run --rm -d -p '127.0.0.1::2222' --env-file $fixtureEnv -e 'USER_NAME=smoke' -e 'PASSWORD_ACCESS=true' `
        'linuxserver/openssh-server@sha256:46f115de7c251558297e7e87566fc3fc08544b63e55502b5cf294454db5d29d1'
    Check-Exit 'Start disposable loopback SSH'
    if ($id -notmatch '^[a-f0-9]{64}$') { throw 'Docker did not return a container ID' }
    $container = $id
    $binding = & docker port $container '2222/tcp'
    Check-Exit 'Read loopback SSH port'
    if ($binding -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Fixture must use loopback' }
    $port = [int]$Matches[1]
    [IO.File]::WriteAllText((Join-Path $scratch 'port'), [string]$port)
    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while (-not $ready -and [DateTime]::UtcNow -lt $deadline) {
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $client.Connect('127.0.0.1', $port)
            $stream = $client.GetStream()
            $stream.ReadTimeout = 500
            $buffer = [byte[]]::new(128)
            $count = $stream.Read($buffer, 0, $buffer.Length)
            $ready = [Text.Encoding]::ASCII.GetString($buffer, 0, $count).StartsWith('SSH-')
        } catch [Net.Sockets.SocketException] {} catch [IO.IOException] {} finally { $client.Dispose() }
        if (-not $ready) { Start-Sleep -Milliseconds 100 }
    }
    if (-not $ready) { throw 'Fixture SSH banner unavailable' }
    Write-Output "OpenSSH fixture ready on $binding"
    Run-Inspection 'setup'
    $first = Start-Shell 'first'
    $survivor = Start-Shell 'survivor'
    Run-Inspection 'live'
    $first.Kill()
    if (-not $first.WaitForExit(10000)) { throw 'First client did not exit' }
    Run-Inspection 'recovered'
    $retry = Start-Shell 'retry'
    & docker exec $container touch /tmp/recent-release
    Check-Exit 'Release the surviving remote shells'
    foreach ($shell in @($survivor, $retry)) {
        if (-not $shell.WaitForExit(15000) -or $shell.ExitCode -ne 0) {
            throw 'A surviving shell failed to report its final marker'
        }
    }
    Run-Inspection 'forget'
    Write-Output 'Three SSH shells verified interrupted history, surviving output, reconnect and forget.'
} finally {
    foreach ($process in $processes) {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
    if ($null -ne $container) { & docker rm -fv $container | Out-Null }
    $resolved = [IO.Path]::GetFullPath($scratch)
    if ([IO.Path]::GetDirectoryName($resolved) -ne $scratchRoot -or
        [IO.Path]::GetFileName($resolved) -notmatch '^scoplen-recent-[a-f0-9]{32}$') {
        throw 'Unexpected fixture directory'
    }
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
}
