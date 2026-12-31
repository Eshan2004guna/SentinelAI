using System;
using System.Collections.Generic;

namespace SentinelAI.Core;

public sealed record ProcessReading(
    int ProcessId,
    string Name,
    double? CpuPercent,
    long? WorkingSetBytes);

public sealed record MonitoringSnapshot(
    DateTimeOffset CapturedAt,
    double? CpuPercent,
    ulong? MemoryTotalBytes,
    ulong? MemoryAvailableBytes,
    string? SystemDrive,
    long? DiskTotalBytes,
    long? DiskFreeBytes,
    TimeSpan Uptime,
    int? ProcessCount,
    IReadOnlyList<ProcessReading> Processes)
{
    public double? MemoryUsedPercent => MemoryTotalBytes is > 0 && MemoryAvailableBytes.HasValue
        ? Math.Clamp(100.0 * (1.0 - (double)MemoryAvailableBytes.Value / MemoryTotalBytes.Value), 0.0, 100.0)
        : null;

    public double? DiskUsedPercent => DiskTotalBytes is > 0 && DiskFreeBytes.HasValue
        ? Math.Clamp(100.0 * (1.0 - (double)DiskFreeBytes.Value / DiskTotalBytes.Value), 0.0, 100.0)
        : null;
}
