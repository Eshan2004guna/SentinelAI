# Shared local validation helpers. Dot-sourcing does not launch or modify the app.
$SentinelVersion = '0.14.0'
$SentinelInstallerName = 'SentinelAI-Setup-0.14.0-win-x64.exe'
$SentinelAppId = '{1D29193F-9A92-4CDD-9F13-BE67CB095230}'

function Assert-ReleasePayload {
    param([Parameter(Mandatory=$true)][string]$Directory)
    $root = (Resolve-Path -LiteralPath $Directory).Path
    $required = @(
        'SentinelAI.Desktop.exe', 'SentinelAI.Desktop.dll',
        'SentinelAI.Core.dll', 'SentinelAI.Security.dll', 'SentinelAI.Infrastructure.dll',
        'SentinelAI.Desktop.deps.json', 'SentinelAI.Desktop.runtimeconfig.json',
        'Microsoft.Data.Sqlite.dll', 'SQLitePCLRaw.core.dll',
        'coreclr.dll', 'hostfxr.dll', 'hostpolicy.dll',
        'PresentationFramework.dll', 'System.Windows.Forms.dll'
    )
    foreach ($name in $required) {
        $full = Join-Path $root $name
        if (!(Test-Path -LiteralPath $full -PathType Leaf) -or (Get-Item -LiteralPath $full).Length -eq 0) {
            throw "Missing or empty release file: $name"
        }
    }
    $nativeSqlite = @(Get-ChildItem -LiteralPath $root -Filter 'e_sqlite3.dll' -File -Recurse)
    if ($nativeSqlite.Count -eq 0 -or $nativeSqlite[0].Length -eq 0) {
        throw 'Native SQLite runtime was not published.'
    }
    $runtime = Get-Content -LiteralPath (Join-Path $root 'SentinelAI.Desktop.runtimeconfig.json') -Raw | ConvertFrom-Json
    $frameworks = @($runtime.runtimeOptions.includedFrameworks | ForEach-Object { $_.name })
    if ($frameworks -notcontains 'Microsoft.NETCore.App' -or $frameworks -notcontains 'Microsoft.WindowsDesktop.App') {
        throw 'Expected bundled .NET runtime and Windows Desktop framework.'
    }
    $assemblyVersion = [System.Reflection.AssemblyName]::GetAssemblyName((Join-Path $root 'SentinelAI.Desktop.dll')).Version
    if ($assemblyVersion.ToString() -ne "$SentinelVersion.0") {
        throw "Unexpected desktop assembly version: $assemblyVersion"
    }
    # Check PE architecture of the x64 apphost, rather than relying on its filename.
    $stream = [System.IO.File]::OpenRead((Join-Path $root 'SentinelAI.Desktop.exe'))
    $reader = [System.IO.BinaryReader]::new($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'Invalid apphost DOS header.' }
        $stream.Position = 0x3C
        $offset = $reader.ReadInt32()
        if ($offset -lt 0 -or $offset -gt ($stream.Length - 6)) { throw 'Invalid apphost PE offset.' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw 'Expected an AMD64 Windows apphost.'
        }
    }
    finally { $reader.Dispose(); $stream.Dispose() }
    Write-Host 'PASS: Self-contained x64 payload, WPF/WinForms, SQLite and release version' -ForegroundColor Green
}

function Assert-ReleaseInstaller {
    param([Parameter(Mandatory=$true)][string]$InstallerPath)
    $item = Get-Item -LiteralPath $InstallerPath
    if ($item.PSIsContainer -or $item.Name -ne $SentinelInstallerName -or $item.Length -lt 1MB) {
        throw 'Expected a complete SentinelAI installer EXE.'
    }
    $version = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($item.FullName)
    if ($version.FileMajorPart -ne 0 -or $version.FileMinorPart -ne 14 -or
        $version.FileBuildPart -ne 0 -or $version.FilePrivatePart -ne 0) {
        throw "Unexpected installer file version: $($version.FileVersion)"
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName
    if ($signature.Status -notin @('NotSigned', 'Valid')) {
        throw "Installer signature status requires review: $($signature.Status)"
    }
    Write-Host "PASS: Installer version and signature status ($($signature.Status))" -ForegroundColor Green
}
