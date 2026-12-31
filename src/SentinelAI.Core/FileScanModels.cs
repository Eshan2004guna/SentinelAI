using System;
using System.Collections.Generic;

namespace SentinelAI.Core;

public enum FileScanMode { Quick, Drive, Custom }
public enum FileScanOutcome { Completed, Limited, Cancelled }

public sealed record ScanLimits(int MaxFiles, int MaxDirectories, long MaxFileBytes, long MaxTotalBytes)
{
    private const long MiB = 1024L * 1024;
    public static ScanLimits ForMode(FileScanMode mode) => mode switch
    {
        FileScanMode.Quick => new(2500, 1500, 64 * MiB, 512 * MiB),
        FileScanMode.Drive => new(30000, 10000, 64 * MiB, 2048 * MiB),
        _ => new(10000, 5000, 64 * MiB, 1024 * MiB)
    };
}

public sealed record FileScanObservation(string Path, long SizeBytes, DateTime LastWriteUtc,
    string Sha256, IReadOnlyList<string> Indicators);

public sealed record FileScanProgress(int FilesExamined, int FilesHashed, int DirectoriesVisited,
    int SkippedEntries, int Errors, int FilesWithIndicators, long BytesRead);

public sealed record FileScanReport(FileScanMode Mode, DateTimeOffset StartedAt, DateTimeOffset FinishedAt,
    FileScanOutcome Outcome, string? LimitReason, FileScanProgress Progress,
    IReadOnlyList<FileScanObservation> Results);
