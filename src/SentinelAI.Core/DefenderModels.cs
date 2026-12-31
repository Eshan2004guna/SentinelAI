using System;

namespace SentinelAI.Core;

public sealed record DefenderProtectionStatus
{
    public bool? AntivirusEnabled { get; init; }
    public bool? RealTimeProtectionEnabled { get; init; }
    public bool? AMServiceEnabled { get; init; }
    public bool? BehaviorMonitorEnabled { get; init; }
    public bool? AntivirusSignatureOutOfDate { get; init; }
    public string? AMRunningMode { get; init; }
    public string? AntivirusSignatureVersion { get; init; }
    public string? AntivirusSignatureLastUpdated { get; init; }
    public string? AMEngineVersion { get; init; }
    public string? QuickScanEndTime { get; init; }
    public string? FullScanEndTime { get; init; }
}

public sealed record DefenderThreatRecord
{
    public string? ThreatId { get; init; }
    public string? Name { get; init; }
    public string? SeverityCode { get; init; }
    public string? CategoryCode { get; init; }
    public bool? IsActive { get; init; }
    public bool? DidThreatExecute { get; init; }
    public string[] Resources { get; init; } = Array.Empty<string>();
}

public sealed record DefenderDetectionRecord
{
    public string? ThreatId { get; init; }
    public string? DetectionId { get; init; }
    public string? InitialDetectionTime { get; init; }
    public string? RemediationTime { get; init; }
    public string? StatusCode { get; init; }
    public bool? ActionSuccess { get; init; }
    public string? ErrorCode { get; init; }
    public string[] Resources { get; init; } = Array.Empty<string>();
}

public sealed record DefenderSnapshot
{
    public int SchemaVersion { get; init; }
    public bool StatusRead { get; init; }
    public bool ThreatsRead { get; init; }
    public bool DetectionsRead { get; init; }
    public DefenderProtectionStatus? Status { get; init; }
    public DefenderThreatRecord[] Threats { get; init; } = Array.Empty<DefenderThreatRecord>();
    public DefenderDetectionRecord[] Detections { get; init; } = Array.Empty<DefenderDetectionRecord>();
    public bool ThreatsTruncated { get; init; }
    public bool DetectionsTruncated { get; init; }
    public string? StatusError { get; init; }
    public string? ThreatsError { get; init; }
    public string? DetectionsError { get; init; }
    public DateTimeOffset ReadAt { get; init; } = DateTimeOffset.Now;

    public static DefenderSnapshot Unavailable(string reason) => new()
    {
        SchemaVersion = 1,
        StatusError = reason,
        ThreatsError = reason,
        DetectionsError = reason
    };
}
