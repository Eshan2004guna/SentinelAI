# SentinelAI 0.14.0 — Installable developer preview

SentinelAI is a Windows security-explanation and review assistant, not a
standalone antivirus or an automatic remediation product.

## Release
- Existing read-only monitoring, approved inventory, Defender reporting,
  process/network/startup review, assessment, optional AI, guided review,
  local SQLite reports and session-only tray behavior remain.
- Self-contained x64 Windows publishing (no separate .NET runtime download
  should be needed by the person installing the published application).
- Per-user Inno Setup installer and uninstall registration, Start menu shortcut,
  optional desktop shortcut, fixed application location, original shield icon.
- Bundle file SHA-256 and release manifest for local verification and GitHub release.
- App and installer are unsigned unless separately signed. A hash is only an
  integrity check against a trusted expected value, not proof of publisher identity.
  Build and test locally before sharing. Signed production distribution, independent
  security audit, and extensive OS compatibility testing are out of scope.

## Operating boundaries
- Setup requests no elevation and does not install background Windows services,
  drivers, scheduled tasks, auto-start or antivirus exclusions. The app manifest
  requests the invoking user's token; it does not prevent a user from explicitly
  choosing an elevated launch.
- The app uses a per-session lifetime marker so setup/uninstall can ask for a
  graceful exit. Exit SentinelAI's tray session before installing or removing it.
  Do not kill or disable security software to resolve setup errors.
- Optional cloud AI approval is separate from installer and monitoring.
- Program files: %LOCALAPPDATA%\Programs\SentinelAI.
- Saved report data: %LOCALAPPDATA%\SentinelAI\history-v1.db.
  Uninstall preserves history, user exports and unrelated files. Back up any
  reports you wish to retain; remove them using Reports & history if desired.
- Target: x64-compatible Windows, Windows 10 build 19045 or newer allowed by
  setup. Verify on supported Windows versions; Windows 11 x64 is the primary
  test environment. ARM64 emulation and other configurations are not yet tested.

## Build requirements and procedure
Windows, .NET 10 SDK, Git, Inno Setup 6.3+ or 7 (official distribution).
Check the applicable Inno Setup license before commercial use.
Download Inno Setup: https://jrsoftware.org/isdl.php
The compiler is a build-time dependency, not needed on the target PC.
Use a standard-user PowerShell terminal in the repo, and close SentinelAI.

    dotnet build
    dotnet run --project tests/SentinelAI.Background.Smoke
    dotnet run --project tests/SentinelAI.History.Smoke
    .\scripts\Build-Release.ps1

For a compiler outside default install locations, pass
`-IsccPath "C:\path\to\ISCC.exe"`. No dependency installation is performed
by the script. Package/runtime restore may need network access.
The script checks payload structure, versions, architecture and signature status.
It creates a unique ignored build directory, without deleting previous builds:

    artifacts\release\v0.14.0-win-x64\<build-id>\setup\

Output files: installer EXE, SHA256SUMS.txt, release-manifest.json.
The adjacent publish directory contains the unpacked self-contained build.
Choose the successful release folder printed by the script and verify it:

    .\scripts\Test-Release.ps1 -ReleaseDirectory "<printed setup directory>"

## Install verification (manual consent required)
1. Double-click your locally built installer only after checking origin/hash.
   Review the preview notice. Choose the optional shortcut if wanted.
   Do not bypass a Windows reputation/organization warning; review the cause
   and signing status first.
2. Finish interactive setup (opening the app is optional and unchecked).
3. From the repo, verify installed files, version, uninstall registration,
   Start menu shortcut and optional startup/normal close:

       .\scripts\Test-InstalledRelease.ps1 -LaunchCheck

4. Open the installed Start menu entry. Check Settings shows 0.14.0.
   Verify local monitoring and tray enable/minimize/restore/exit. Review any
   existing saved reports or save a non-sensitive test report if desired.
5. Uninstall interactively via Windows Settings > Apps > Installed apps >
   SentinelAI (first exit all app and tray instances).
   Run:

       .\scripts\Test-InstalledRelease.ps1 -ExpectUninstalled

   The test checks uninstall metadata, program executable and Start menu entry.
   It reports whether a local history DB exists but does not inspect or delete it.
   Reinstall if you want to keep using SentinelAI.

## GitHub preview release
Commit only source files; the generated artifacts directory is ignored.
Merge the feature branch, pull main, create tag v0.14.0 and push it after tests.
Open Releases > Draft a new release, select v0.14.0, mark it as pre-release,
describe the limits above and attach the installer, checksum and manifest from
the verified build. Prefer rebuilding from clean tagged main before attaching
release assets. If the binary is subsequently code-signed, recompute hashes
and manifest for the final signed binary before sharing; the included scripts
do not generate a signature. Nothing is uploaded automatically.

Official documentation:
https://learn.microsoft.com/en-us/dotnet/core/deploying/
https://jrsoftware.org/inno-setup/documentation/topic_setup_privilegesrequired.htm
https://jrsoftware.org/inno-setup/documentation/topic_setup_appmutex.htm
