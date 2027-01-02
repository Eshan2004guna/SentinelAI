using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace SentinelAI.Core;

public enum HistoryKind { Assessment, FileInventory, Remediation }

public sealed record AssessmentHistorySummary(
    IReadOnlyList<AssistantCoverageSummary> Coverage, IReadOnlyList<AssistantFindingSummary> Findings)
{
    [JsonIgnore] public int Usable => Coverage.Count(c => c.State is "Available" or "Limited");
    [JsonIgnore] public int Urgent => Findings.Count(f => f.Priority == nameof(ReviewPriority.UrgentReview));
    [JsonIgnore] public int Review => Findings.Count(f => f.Priority == nameof(ReviewPriority.Review));
    [JsonIgnore] public int Context => Findings.Count(f => f.Priority == nameof(ReviewPriority.Context));
}

public sealed record InventoryHistorySummary(FileScanMode Mode, FileScanOutcome Outcome,
    int Examined, int Hashed, int WithIndicators, int Skipped, int Errors, long BytesRead);

public sealed record RemediationHistorySummary(string RuleId, ReviewPriority Priority,
    int ReviewedSteps, int TotalSteps, RecheckOutcome? Recheck, DateTimeOffset? RecheckedAt);

public sealed record HistoryEntry(Guid Id, HistoryKind Kind, DateTimeOffset SavedAt, DateTimeOffset ObservedAt,
    AssessmentHistorySummary? Assessment = null, InventoryHistorySummary? Inventory = null,
    RemediationHistorySummary? Remediation = null);

public sealed record HistoryReadResult(IReadOnlyList<HistoryEntry> Records, int InvalidRows);

/// <summary>Reject unknown labels, raw local strings, invalid counters and inconsistent payloads.</summary>
public static class HistorySchema
{
    public const int MaxRecords = 250;
    public const int MaxPayloadChars = 16000;
    private static readonly string[] Modules = { "Threat center", "Scan center", "Process explorer",
        "Network monitor", "Startup review", "Device health" };

    private static bool IsNamed<T>(string? value) where T : struct, Enum =>
        value is not null && Enum.TryParse<T>(value, out var parsed) && Enum.IsDefined(parsed) && parsed.ToString() == value;

    public static bool Valid(HistoryEntry? row)
    {
        if (row is null || row.Id == Guid.Empty || row.SavedAt == default || row.ObservedAt == default ||
            row.ObservedAt > row.SavedAt) return false;
        switch (row.Kind)
        {
            case HistoryKind.Assessment:
                if (row.Assessment is not { } a || row.Inventory is not null || row.Remediation is not null ||
                    a.Coverage is null || a.Findings is null || a.Coverage.Count != Modules.Length || a.Findings.Count > 10)
                    return false;
                return a.Coverage.All(c => c is not null && Modules.Contains(c.Module, StringComparer.Ordinal) &&
                        IsNamed<EvidenceCoverage>(c.State)) &&
                    a.Coverage.Select(c => c.Module).Distinct(StringComparer.Ordinal).Count() == Modules.Length &&
                    a.Findings.All(f => f is not null && SecurityAssistant.Rule(f.Id) is not null &&
                        IsNamed<ReviewPriority>(f.Priority) && IsNamed<EvidenceKind>(f.Kind)) &&
                    a.Findings.Select(f => f.Id).Distinct(StringComparer.Ordinal).Count() == a.Findings.Count;
            case HistoryKind.FileInventory:
                return row.Assessment is null && row.Remediation is null && row.Inventory is { } i &&
                    Enum.IsDefined(i.Mode) && Enum.IsDefined(i.Outcome) &&
                    i.Examined >= i.Hashed && i.Hashed >= i.WithIndicators && i.WithIndicators >= 0 &&
                    i.Skipped >= 0 && i.Errors >= 0 && i.BytesRead >= 0;
            case HistoryKind.Remediation:
                return row.Assessment is null && row.Inventory is null && row.Remediation is { } r &&
                    SecurityAssistant.Rule(r.RuleId) is not null && Enum.IsDefined(r.Priority) &&
                    r.TotalSteps == 3 && r.ReviewedSteps >= 0 && r.ReviewedSteps <= r.TotalSteps &&
                    (r.Recheck is null ? r.RecheckedAt is null :
                        Enum.IsDefined(r.Recheck.Value) && r.RecheckedAt.HasValue && r.RecheckedAt.Value <= row.SavedAt &&
                        r.RecheckedAt.Value >= row.ObservedAt);
            default: return false;
        }
    }
}
