# SPDX-License-Identifier: Apache-2.0

param([switch]$CheckpointOnly, [switch]$WatchPolicy)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$scratchRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\', '/')
$scratch = Join-Path $scratchRoot ('scoplen-reconnect-' + [guid]::NewGuid().ToString('N'))
$container = 'scoplen-reconnect-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$privateHost = "$container.invalid"
$watchers = [Collections.Generic.List[object]]::new()
function Check-LastExit([string]$description) {
    if ($LASTEXITCODE -ne 0) { throw "$description failed (exit $LASTEXITCODE)" }
}
try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    $password = 'disposable-fixture-' + [guid]::NewGuid().ToString('N')
    $passwordFile = Join-Path $scratch 'password'
    Set-Content -LiteralPath $passwordFile -Value $password -NoNewline -Encoding utf8
    & cargo build --locked -p scoplen-client-core --example ssh_session_reconnect_smoke *> (Join-Path $scratch 'build.log')
    if ($LASTEXITCODE -ne 0) {
        Get-Content -LiteralPath (Join-Path $scratch 'build.log') -Tail 35
        throw 'build reconnect fixture failed'
    }
    $suffix = if ($IsWindows) { '.exe' } else { '' }
    $metadata = & cargo metadata --locked --format-version 1 --no-deps | ConvertFrom-Json
    Check-LastExit 'read configured Cargo target directory'
    $targetRoot = $metadata.target_directory
    $smoke = Join-Path $targetRoot "debug/examples/ssh_session_reconnect_smoke$suffix"
    $bindings = @('-p', '127.0.0.1::2222')
    if ($WatchPolicy) { $bindings += @('-p', '127.0.0.1::2224') }
    & docker run --rm -d --name $container --hostname $privateHost @bindings `
        -e 'USER_NAME=smoke' -e "USER_PASSWORD=$password" -e 'PASSWORD_ACCESS=true' `
        'linuxserver/openssh-server@sha256:46f115de7c251558297e7e87566fc3fc08544b63e55502b5cf294454db5d29d1' | Out-Null
    Check-LastExit 'start isolated OpenSSH fixture'
    $binding = & docker port $container '2222/tcp'
    Check-LastExit 'read OpenSSH port'
    if ($binding -notmatch '^127\.0\.0\.1:(\d+)$') { throw "Unexpected OpenSSH binding: $binding" }
    $port = [int]$Matches[1]
    $ready = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $probe = [Net.Sockets.TcpClient]::new()
        try {
            if ($probe.ConnectAsync('127.0.0.1', $port).Wait([TimeSpan]::FromSeconds(1)) -and $probe.Connected) {
                $stream = $probe.GetStream()
                $stream.ReadTimeout = 500
                $banner = [byte[]]::new(256)
                $count = $stream.Read($banner, 0, $banner.Length)
                if ([Text.Encoding]::ASCII.GetString($banner, 0, $count).StartsWith('SSH-')) {
                    $ready = $true
                    break
                }
            }
        } catch {} finally { $probe.Dispose() }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) { throw 'OpenSSH fixture did not become ready' }
    if ($WatchPolicy) {
        $jumpBinding = & docker port $container '2224/tcp'
        Check-LastExit 'read Jump OpenSSH port'
        if ($jumpBinding -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Jump fixture was not bound to loopback' }
        $jumpPort = [int]$Matches[1]
        $jumpSetup = @'
set -eu
getent hosts "$1" >/dev/null
ssh-keygen -q -t ed25519 -N '' -f /tmp/scoplen-reconnect-jump-host
cat > /tmp/scoplen-reconnect-jump.conf <<CONF
Port 2224
HostKey /tmp/scoplen-reconnect-jump-host
PidFile /tmp/scoplen-reconnect-jump.pid
AllowTcpForwarding local
PermitOpen $1:2222
PerSourcePenalties no
UsePAM no
PasswordAuthentication yes
LogLevel VERBOSE
CONF
/usr/sbin/sshd.pam -t -f /tmp/scoplen-reconnect-jump.conf
/usr/sbin/sshd.pam -E /tmp/scoplen-reconnect-jump.log -f /tmp/scoplen-reconnect-jump.conf
'@
        & docker exec $container sh -c ($jumpSetup.Replace("`r", '')) 'setup-reconnect-jump' $privateHost
        Check-LastExit 'start forwarding-enabled Jump fixture'
        foreach ($mode in @('initial-dial', 'initial-auth', 'initial-config', 'normal-exit', 'input-failure', 'stop-backoff', 'exhaustion', 'exhaustion-jump', 'exhaustion-after-stable')) {
            $start = [Diagnostics.ProcessStartInfo]::new($smoke)
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $fixturePort = if ($mode -eq 'exhaustion-jump') { $jumpPort } else { $port }
            foreach ($argument in @($mode, '127.0.0.1', $fixturePort, $passwordFile)) {
                $start.ArgumentList.Add([string]$argument)
            }
            if ($mode -eq 'exhaustion-jump') { $start.ArgumentList.Add($privateHost) }
            $start.ArgumentList.Add('--watch-quiet')
            $check = [Diagnostics.Process]::Start($start)
            $watchers.Add(@{
                Mode = $mode
                Process = $check
                Output = $check.StandardOutput.ReadToEndAsync()
                Errors = $check.StandardError.ReadToEndAsync()
            })
        }
        $failed = @()
        foreach ($watcher in $watchers) {
            if (-not $watcher.Process.WaitForExit(160000)) { throw "$($watcher.Mode) did not settle" }
            Write-Output $watcher.Output.GetAwaiter().GetResult().Trim()
            $reportedErrors = $watcher.Errors.GetAwaiter().GetResult().Trim()
            if ($reportedErrors) { Write-Output $reportedErrors }
            if ($watcher.Process.ExitCode -ne 0) { $failed += $watcher.Mode }
        }
        if ($failed.Count -ne 0) { throw "OpenSSH policy checks failed: $($failed -join ', ')" }
        $jumpAuthentications = & docker exec $container grep -c '^Accepted password for smoke ' /tmp/scoplen-reconnect-jump.log
        Check-LastExit 'read Jump fixture authentication count'
        if ([int]$jumpAuthentications -ne 1) { throw "Expected one ready Jump authentication, observed $jumpAuthentications" }
        Write-Output 'exhaustion-jump: OpenSSH recorded one initial Jump authentication'
        return
    }
    $modes = if ($CheckpointOnly) { @('checkpoint-restart') } else {
        @('normal-exit', 'input-failure', 'reconnect', 'reconnect-input', 'reconnect-resize', 'stop-backoff', 'stop-preparation', 'config-change', 'auth-change', 'exhaustion', 'checkpoint-restart')
    }
    foreach ($mode in $modes) {
        & $smoke $mode '127.0.0.1' $port $passwordFile
        Check-LastExit "$mode real SSH session manager"
    }
} finally {
    foreach ($watcher in $watchers) {
        if (-not $watcher.Process.HasExited) { $watcher.Process.Kill($true) }
        $watcher.Process.Dispose()
    }
    & docker rm -f $container 2>$null | Out-Null
    if (Test-Path -LiteralPath $scratch) {
        $resolvedScratch = [System.IO.Path]::GetFullPath($scratch)
        if (-not $resolvedScratch.StartsWith($scratchRoot + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing cleanup outside temporary directory: $resolvedScratch"
        }
        Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
    }
}
