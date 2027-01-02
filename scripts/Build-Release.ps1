[CmdletBinding()]
param([string]$IsccPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Release-Common.ps1')
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ($env:OS -ne 'Windows_NT') { throw 'Build the Windows installer on Windows.' }

function Find-InstallerCompiler {
    if ($IsccPath) {
        $candidate = Get-Item -LiteralPath $IsccPath
        if ($candidate.PSIsContainer -or $candidate.Name -ne 'ISCC.exe') { throw 'Specify the full path to ISCC.exe.' }
        return $candidate.FullName
    }
    $command = Get-Command ISCC.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }
    $roots = @([Environment]::GetEnvironmentVariable('ProgramFiles'), [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'), (Join-Path $env:LOCALAPPDATA 'Programs')) |
        Where-Object { ![string]::IsNullOrWhiteSpace($_) }
    foreach ($root in $roots) {
        foreach ($version in @('7', '6')) {
            $candidate = Join-Path $root "Inno Setup $version\ISCC.exe"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                return (Resolve-Path -LiteralPath $candidate).Path
            }
        }
    }
    throw 'Inno Setup 6.3+ or 7 is required. Install it from https://jrsoftware.org/isdl.php or pass -IsccPath.'
}

$compiler = Find-InstallerCompiler
$compilerVersion = (Get-Item -LiteralPath $compiler).VersionInfo
if ($compilerVersion.FileMajorPart -gt 0 -and ($compilerVersion.FileMajorPart -lt 6 -or
    ($compilerVersion.FileMajorPart -eq 6 -and $compilerVersion.FileMinorPart -lt 3))) {
    throw "Inno Setup 6.3+ or 7 required; found $($compilerVersion.FileVersion)."
}
Write-Host "Compiler: $compiler ($($compilerVersion.FileVersion))"
Write-Host 'Only build with a trusted installer compiler.'

if (@(Get-Process -Name 'SentinelAI.Desktop' -ErrorAction SilentlyContinue).Count -gt 0) {
    throw 'Close SentinelAI, including any tray-hidden session, before building.'
}
# Each invocation has its own directory: no recursive deletion, reuse or stale installer.
$runName = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$runRoot = Join-Path $repo "artifacts\release\v$SentinelVersion-win-x64\$runName"
if (Test-Path -LiteralPath $runRoot) { throw 'Generated release directory already exists.' }
[void](New-Item -ItemType Directory -Path $runRoot -Force)
$publish = Join-Path $runRoot 'publish'
$setup = Join-Path $runRoot 'setup'
$project = Join-Path $repo 'src\SentinelAI.Desktop\SentinelAI.Desktop.csproj'

Write-Host "Publishing self-contained Windows x64 build to $publish"
$publishArgs = @('publish', $project, '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '-o', $publish,
    '-p:PublishSingleFile=false', '-p:PublishTrimmed=false', '-p:PublishReadyToRun=false',
    '-p:DebugType=None', '-p:DebugSymbols=false')
& dotnet @publishArgs
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed (exit $LASTEXITCODE)." }
Assert-ReleasePayload -Directory $publish

Copy-Item -LiteralPath (Join-Path $repo 'installer\SentinelAI.iss') -Destination $runRoot
Copy-Item -LiteralPath (Join-Path $repo 'installer\INSTALL-NOTICE.txt') -Destination $runRoot
Copy-Item -LiteralPath (Join-Path $repo 'src\SentinelAI.Desktop\Assets\SentinelAI.ico') -Destination $runRoot
# The notice and original third-party license/notice files are retained in the
# published folder; setup recursively packages the output.
Copy-Item -LiteralPath (Join-Path $runRoot 'INSTALL-NOTICE.txt') -Destination $publish
Write-Host 'Compiling Windows Setup. This may take several minutes.'
Push-Location $runRoot
try {
    & $compiler '/Qp' (Join-Path $runRoot 'SentinelAI.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed (exit $LASTEXITCODE)." }
}
finally { Pop-Location }
$installer = Join-Path $setup $SentinelInstallerName
Assert-ReleaseInstaller -InstallerPath $installer

$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
$signature = (Get-AuthenticodeSignature -LiteralPath $installer).Status.ToString()
$item = Get-Item -LiteralPath $installer
[System.IO.File]::WriteAllText((Join-Path $setup 'SHA256SUMS.txt'),
    "$hash  $SentinelInstallerName" + [Environment]::NewLine,
    [System.Text.UTF8Encoding]::new($false))
# Report only release metadata; no username, file paths, machine name, or secrets.
$metadata = [ordered]@{
    application = 'SentinelAI'
    version = $SentinelVersion
    channel = 'developer-preview'
    runtime = 'win-x64'
    selfContained = $true
    installer = $SentinelInstallerName
    bytes = $item.Length
    sha256 = $hash
    signatureStatus = $signature
    builtUtc = [DateTime]::UtcNow.ToString('o')
}
[System.IO.File]::WriteAllText((Join-Path $setup 'release-manifest.json'),
    ($metadata | ConvertTo-Json -Depth 3) + [Environment]::NewLine,
    [System.Text.UTF8Encoding]::new($false))
Write-Host 'PASS: Installer created; SHA-256 and manifest written.' -ForegroundColor Green
Write-Host "INSTALLER: $installer" -ForegroundColor Cyan
Write-Host "RELEASE DIRECTORY: $setup" -ForegroundColor Cyan
Write-Host "SIGNATURE: $signature"
Write-Host 'Development preview. Review/test locally before release. No installation or upload was performed.'
