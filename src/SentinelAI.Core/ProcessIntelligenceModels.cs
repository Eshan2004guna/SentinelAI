using System;
using System.Collections.Generic;

namespace SentinelAI.Core;

public sealed record ProcessExplorerEntry(int ProcessId, string Name, long? StartUtcTicks,
    double? CpuPercent, long? WorkingSetBytes)
{
    // Resource observations, not a security classification.
    public bool HasResourceNotice => CpuPercent is >= 25 || WorkingSetBytes is >= 536870912;
}

public sealed record ProcessExplorerSnapshot(DateTimeOffset CapturedAt, int EnumeratedCount,
    bool Truncated, IReadOnlyList<ProcessExplorerEntry> Entries);

public sealed record AuthenticodeReading
{
    public int SchemaVersion { get; init; }
    public string? Status { get; init; }
    public string? SignerSubject { get; init; }
    public string? SignatureType { get; init; }
    public string? StatusMessage { get; init; }
}

public sealed record ProcessInspectionResult(int ProcessId, string Name, string? ExecutablePath,
    long? FileSizeBytes, string? Sha256, AuthenticodeReading? Signature, string Note);
