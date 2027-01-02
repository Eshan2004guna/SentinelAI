# SentinelAI

**AI-assisted Windows security review and device diagnostics** · Developer preview v0.14.0

SentinelAI helps a Windows user understand device observations, Microsoft
Defender status, and suggested manual next steps. It is designed as a local-first
assistant, not a standalone antivirus, and does not claim to find or fix every
infection. Keep a trusted security provider enabled.

## Features
| Area | Implementation |
|---|---|
| Device health | Live CPU, memory, system drive, uptime and process observations |
| Scan center | Bounded SHA-256 inventory of approved local files; not a malware scanner |
| Threat center | Microsoft Defender protection status and recorded threats |
| Process explorer | Local process snapshots, executable fingerprints, Authenticode status |
| Network monitor | Local connection and adapter metadata, no packet payload capture |
| Startup review | Inventory of startup registrations, services and scheduled tasks |
| Security assessment | Evidence-based findings, source coverage and review priorities |
| AI assistant | Offline explanations and separately approved optional cloud AI requests |
| Guided remediation | Manual, user-approved checklists and follow-up observations |
| Reports and history | Explicitly saved local SQLite summaries and CSV/HTML export |
| Permissions | Current administrator-role context, no automatic elevation |
| Background mode | User-approved session tray, pause/resume/stop and resource notices |

## Architecture

    SentinelAI.slnx
    src/
      SentinelAI.Desktop/          WPF user interface
      SentinelAI.Core/             Domain models and session state
      SentinelAI.Security/         Inventory, assessment, guidance and summaries
      SentinelAI.Infrastructure/  Windows readers, AI client and SQLite storage
    tests/                         Smoke test projects
    installer/                     Inno Setup definition and preview notice
    scripts/                       Release build and verification scripts
    docs/                          Release instructions

## Development
Requirements: Windows x64, .NET 10 SDK, Git. Inno Setup 6.3+ or 7 is
required only when building the installer.

    dotnet build
    dotnet run --project src/SentinelAI.Desktop

Regression examples:

    dotnet run --project tests/SentinelAI.Background.Smoke
    dotnet run --project tests/SentinelAI.History.Smoke

See the [release instructions](docs/RELEASE-0.14.0.md) for creating the
self-contained installer, verifying it, testing install/uninstall and publishing
a GitHub pre-release.

## Privacy and limitations
- Default monitoring is local and read-only. File inventory and provider queries
  are limited to user-approved scopes or explicit actions. Resource notices are
  not malware findings.
- Defender is responsible for its own protection and remediation. SentinelAI
  provides observations and explanations, not an antivirus replacement.
- Optional AI requests are previewed and require approval. API keys and
  conversation are session-only. Only explicitly saved reduced reports persist.
- Tray monitoring is opt-in for the current session; no service or automatic
  startup is installed. Setup is per-user and preserves user reports on uninstall.
- This is an unsigned development preview until separately signed and audited.
  Protected data, provider availability, Windows compatibility and evidence
  coverage may vary. It is not a guarantee against compromise.
