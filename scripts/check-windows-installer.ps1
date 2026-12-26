# SPDX-License-Identifier: Apache-2.0

param(
    [Parameter(Mandatory)]
    [string]$Installer,
    [Parameter(Mandatory)]
    [string]$HelperFixture,
    [string]$ProductName = 'Scoplen',
    [string]$ExpectedVersion
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'The NSIS acceptance check requires Windows' }
$package = (Get-Item -LiteralPath $Installer).FullName
$fixture = (Get-Item -LiteralPath $HelperFixture).FullName
$extension = 'HKCU:\Software\Classes\.scoplen-setup'
$association = 'HKCU:\Software\Classes\Scoplen setup'
$vendor = Join-Path 'HKCU:\Software\scoplen' $ProductName
$uninstallKey = Join-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' $ProductName
foreach ($key in @($extension, $association, $vendor, $uninstallKey,
        'HKLM:\Software\Classes\.scoplen-setup', 'HKLM:\Software\Classes\Scoplen setup',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.scoplen-setup')) {
    if (Test-Path -LiteralPath $key) { throw 'NSIS acceptance requires an unused setup-file association and product registration' }
}
if (Get-Process -Name scoplen -ErrorAction SilentlyContinue) {
    throw 'NSIS acceptance requires an independent desktop instance'
}

function Wait-Success([Diagnostics.Process]$process, [int]$milliseconds, [string]$phase) {
    if (-not $process.WaitForExit($milliseconds)) {
        $process.Kill($true)
        $process.WaitForExit()
        throw "Windows installer check timed out during $phase"
    }
    if ($process.ExitCode -ne 0) {
        throw "Windows installer check failed during $phase"
    }
}

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$scratch = Join-Path $temp ('scoplen-nsis-acceptance-' + [guid]::NewGuid().ToString('N'))
$install = Join-Path $scratch 'Scoplen desktop'
$desktop = Join-Path $install 'scoplen.exe'
$helper = Join-Path $install 'sssh.exe'
$uninstaller = Join-Path $install 'uninstall.exe'
$data = Join-Path $scratch 'Local profile'
$testEnvironment = @{
    SPL_DATA_DIR = $data
    SPL_SMOKE_TEST = '1'
    SPL_SMOKE_LINGER_SECS = '0'
    WEBVIEW2_USER_DATA_FOLDER = (Join-Path $scratch 'WebView profile')
}
$passed = $false
$originalPath = [Environment]::GetEnvironmentVariable('Path', 'User')

function Invoke-InstalledCheck([string]$binary, [string]$phase, [string]$arguments) {
    $start = @{
        FilePath = $binary
        WorkingDirectory = $install
        Environment = $testEnvironment
        RedirectStandardOutput = (Join-Path $scratch "$phase.stdout")
        RedirectStandardError = (Join-Path $scratch "$phase.stderr")
        WindowStyle = 'Hidden'
        PassThru = $true
    }
    if ($arguments) { $start.ArgumentList = $arguments }
    Wait-Success (Start-Process @start) 120000 $phase
}

try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    # OpenSSH verifies permissions on the generated configuration and its Includes.
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in @($owner, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
            [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inherit, 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $scratch -AclObject $acl
    $process = Start-Process -FilePath $package -ArgumentList "/S /NS /D=$install" -WindowStyle Hidden -PassThru
    Wait-Success $process 90000 'install'
    $firstPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (@($firstPath.Split(';') | Where-Object { $_ -ieq $install }).Count -ne 1) {
        throw 'The initial installation did not register the CLI exactly once'
    }
    $process = Start-Process -FilePath $package -ArgumentList "/S /NS /D=$install" -WindowStyle Hidden -PassThru
    Wait-Success $process 90000 'repair'
    $currentPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($currentPath -cne $firstPath) {
        throw 'Repair must leave the existing user PATH unchanged'
    }
    $savedPath = $env:Path
    try {
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + $currentPath
        if ((Get-Command sssh -CommandType Application).Source -ine $helper) {
            throw 'A new terminal did not resolve the installed CLI'
        }
        $cliVersion = & sssh --version
        if ($cliVersion -notmatch '^sssh ' -or $LASTEXITCODE -ne 0) {
            throw 'The installed CLI did not start by name'
        }
        if ($ExpectedVersion -and $cliVersion -cne "sssh $ExpectedVersion") {
            throw 'The installed CLI does not match the requested release'
        }
    } finally {
        $env:Path = $savedPath
    }
    if (-not (Test-Path -LiteralPath $desktop -PathType Leaf) -or
        -not (Test-Path -LiteralPath $helper -PathType Leaf)) {
        throw 'The installed desktop or helper is missing'
    }
    # Hidden smoke launches alone cannot catch a console window on normal startup.
    foreach ($binary in @($desktop, $helper)) {
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
        if ($version.ProductName -cne $ProductName -or "sssh $($version.ProductVersion)" -cne $cliVersion) {
            throw "Unexpected Windows version resource for $([IO.Path]::GetFileName($binary))"
        }
        $expected = if ($binary -eq $desktop) { 'WindowsGui' } else { 'WindowsCui' }
        $reader = [System.Reflection.PortableExecutable.PEReader]::new([IO.File]::OpenRead($binary))
        try {
            if ($reader.PEHeaders.PEHeader.Subsystem.ToString() -cne $expected) {
                throw "Expected $expected for $([IO.Path]::GetFileName($binary))"
            }
        } finally {
            $reader.Dispose()
        }
    }
    $command = (Get-Item -LiteralPath (Join-Path $association 'shell\open\command')).GetValue('')
    if ((Get-Item -LiteralPath $extension).GetValue('') -cne 'Scoplen setup' -or
        $command -cne ('"{0}" "%1"' -f $desktop)) {
        throw 'The installed setup-file command must quote both the executable and the selected file'
    }

    foreach ($phase in @('first-launch', 'restart')) {
        Invoke-InstalledCheck $desktop $phase
        # The launch signal also covers a rendered error. The helper must open the Local store.
        Invoke-InstalledCheck $helper "$phase-local-store" 'config generate --profile local --dry-run'
    }
    Invoke-InstalledCheck $fixture 'installed-helper' ('--packaged-helper "{0}" "{1}"' -f $helper, $data)
    $passed = $true
} finally {
    if (Test-Path -LiteralPath $uninstallKey) {
        $location = (Get-ItemProperty -LiteralPath $uninstallKey -Name InstallLocation).InstallLocation.Trim('"')
        if ($location -ine $install) { throw 'Refusing to uninstall an application outside the test directory' }
        $process = Start-Process -FilePath $uninstaller -ArgumentList "/S _?=$install" -WindowStyle Hidden -PassThru
        Wait-Success $process 90000 'uninstall'
        if ([Environment]::GetEnvironmentVariable('Path', 'User') -cne $originalPath) {
            throw 'The uninstaller did not restore the original user PATH'
        }
        if ((Test-Path -LiteralPath $uninstallKey) -or (Test-Path -LiteralPath $association)) {
            throw 'The uninstaller left an active test installation or setup-file handler'
        }
        if (Test-Path -LiteralPath $extension) {
            $key = Get-Item -LiteralPath $extension
            $unexpected = @($key.GetValueNames() | Where-Object {
                $_ -cnotin @('', 'Scoplen setup_backup') -or -not [string]::IsNullOrEmpty($key.GetValue($_))
            })
            if ($key.SubKeyCount -ne 0 -or $unexpected.Count -ne 0) {
                throw 'The uninstaller left an unexpected setup-file registration'
            }
            Remove-Item -LiteralPath $extension
        }
        if (Test-Path -LiteralPath $vendor) {
            $key = Get-Item -LiteralPath $vendor
            if ($key.SubKeyCount -ne 0 -or $key.ValueCount -ne 1 -or $key.GetValue('') -ine $install) {
                throw 'The uninstaller left unexpected product registration values'
            }
            Remove-Item -LiteralPath $vendor
        }
    }
    if ($passed) {
        $owned = Get-Item -LiteralPath $scratch
        if ($owned.Parent.FullName -ine $temp -or $owned.Name -notmatch '^scoplen-nsis-acceptance-[0-9a-f]{32}$' -or
            ($owned.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Refusing cleanup outside the owned installer test directory'
        }
        Remove-Item -LiteralPath $owned.FullName -Recurse -Force
    }
}

Write-Output 'NSIS install, repair, CLI registration, setup-file command, Local first launch and restart, installed helper, and uninstall passed.'
