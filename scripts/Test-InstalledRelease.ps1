[CmdletBinding()]
param([switch]$LaunchCheck, [switch]$ExpectUninstalled)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Release-Common.ps1')
if ($LaunchCheck -and $ExpectUninstalled) { throw 'Choose LaunchCheck or ExpectUninstalled, not both.' }
$program = Join-Path $env:LOCALAPPDATA 'Programs\SentinelAI'
$app = Join-Path $program 'SentinelAI.Desktop.exe'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\' + $SentinelAppId + '_is1'
$history = Join-Path $env:LOCALAPPDATA 'SentinelAI\history-v1.db'
$startMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'SentinelAI\SentinelAI.lnk'
if ($ExpectUninstalled) {
    if (Test-Path -LiteralPath $key) { throw 'SentinelAI uninstall registration still exists.' }
    if (Test-Path -LiteralPath $app) { throw 'Installed SentinelAI executable still exists.' }
    if (Test-Path -LiteralPath $startMenu) { throw 'Start menu shortcut still exists.' }
    Write-Host 'PASS: Installer registration, installed executable and Start menu shortcut removed.' -ForegroundColor Green
    Write-Host "Local history database exists: $(Test-Path -LiteralPath $history) (presence only; no data modified)"
    return
}
if (!(Test-Path -LiteralPath $key)) { throw 'Current-user uninstall registration not found. Run setup interactively first.' }
$entry = Get-ItemProperty -LiteralPath $key
if ($entry.DisplayName -ne 'SentinelAI' -or $entry.DisplayVersion -ne $SentinelVersion -or
    $entry.InstallLocation.TrimEnd('\') -ne $program) {
    throw 'Unexpected installed version or install location.'
}
Write-Host 'PASS: Current-user uninstall registration and install directory' -ForegroundColor Green
Assert-ReleasePayload -Directory $program
if (@(Get-ChildItem -LiteralPath $program -Filter 'unins*.exe' -File).Count -eq 0) {
    throw 'Standard uninstall executable missing.'
}
if (!(Test-Path -LiteralPath $startMenu -PathType Leaf)) { throw 'Start menu shortcut missing.' }
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($startMenu)
try {
    if ($link.TargetPath -ne $app) { throw 'Start menu shortcut does not point to installed application.' }
}
finally {
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link)
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
}
Write-Host 'PASS: Uninstaller binary and Start menu shortcut' -ForegroundColor Green
if ($LaunchCheck) {
    if (@(Get-Process -Name 'SentinelAI.Desktop' -ErrorAction SilentlyContinue).Count -gt 0) {
        throw 'Close existing SentinelAI windows and tray sessions before the optional launch test.'
    }
    # Launch only this installed executable, as the invoking user; no elevation.
    $process = Start-Process -FilePath $app -WorkingDirectory $program -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    try {
        do {
            Start-Sleep -Milliseconds 500
            $process.Refresh()
            if ($process.HasExited) { throw "Application exited during startup: $($process.ExitCode)" }
            if ($process.MainWindowHandle -ne [IntPtr]::Zero -and $process.MainWindowTitle -like 'SentinelAI*') { break }
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($process.MainWindowHandle -eq [IntPtr]::Zero -or $process.MainWindowTitle -notlike 'SentinelAI*') {
            throw 'Timed out waiting for the SentinelAI application window.'
        }
        Write-Host 'PASS: Installed program started and created its main window.' -ForegroundColor Green
        if (!$process.CloseMainWindow() -or !$process.WaitForExit(15000)) {
            throw 'Application started but did not close within the test timeout; close it manually.'
        }
        Write-Host 'PASS: Installed program closed normally.' -ForegroundColor Green
    }
    finally { $process.Dispose() }
}
Write-Host "Local history database exists: $(Test-Path -LiteralPath $history) (presence only; no data modified)"
Write-Host 'Installed-release checks passed. No system settings were changed by the test.' -ForegroundColor Green
