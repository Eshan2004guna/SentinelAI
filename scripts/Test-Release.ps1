[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$ReleaseDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Release-Common.ps1')
$setup = (Resolve-Path -LiteralPath $ReleaseDirectory).Path
$installer = Join-Path $setup $SentinelInstallerName
Assert-ReleaseInstaller -InstallerPath $installer

$manifest = Get-Content -LiteralPath (Join-Path $setup 'release-manifest.json') -Raw | ConvertFrom-Json
$actual = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
$length = (Get-Item -LiteralPath $installer).Length
if ($manifest.application -ne 'SentinelAI' -or $manifest.version -ne $SentinelVersion -or
    $manifest.channel -ne 'developer-preview' -or $manifest.runtime -ne 'win-x64' -or
    $manifest.selfContained -ne $true -or $manifest.installer -ne $SentinelInstallerName -or
    $manifest.sha256 -cne $actual -or $manifest.bytes -ne $length) {
    throw 'Release manifest does not match the installer.'
}
$checksums = (Get-Content -LiteralPath (Join-Path $setup 'SHA256SUMS.txt') -Raw).Trim()
if ($checksums -cne "$actual  $SentinelInstallerName") { throw 'SHA256SUMS.txt does not match the installer.' }
$signature = (Get-AuthenticodeSignature -LiteralPath $installer).Status.ToString()
if ($signature -ne $manifest.signatureStatus) { throw 'Signature status changed after release build.' }
Write-Host 'PASS: Installer hash, byte count, signature status and manifest agree.' -ForegroundColor Green
$publish = Join-Path (Split-Path -Parent $setup) 'publish'
if (Test-Path -LiteralPath $publish -PathType Container) {
    Assert-ReleasePayload -Directory $publish
} else {
    Write-Host 'Published payload not available separately; installer contents not independently inspected.'
}
Write-Host 'Release file checks passed. Actual install/uninstall still needs Windows testing.' -ForegroundColor Green
