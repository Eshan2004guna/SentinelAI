using System;
using SentinelAI.Core;

namespace SentinelAI.Security;

/// <summary>Build only reduced, fixed summaries; never serialize provider snapshots or AI conversations.</summary>
public static class HistorySummaryFactory
{
    public static HistoryEntry FromAssessment(SecurityAssessment assessment, DateTimeOffset savedAt)
    {
        var reduced = SecurityAssistant.Capture(assessment);
        return Validate(new(Guid.NewGuid(), HistoryKind.Assessment, savedAt, assessment.EvaluatedAt,
            Assessment: new(reduced.Coverage, reduced.Findings)));
    }

    public static HistoryEntry FromInventory(FileScanReport report, DateTimeOffset savedAt)
    {
        var p = report.Progress;
        return Validate(new(Guid.NewGuid(), HistoryKind.FileInventory, savedAt, report.FinishedAt,
            Inventory: new(report.Mode, report.Outcome, p.FilesExamined, p.FilesHashed,
                p.FilesWithIndicators, p.SkippedEntries, p.Errors, p.BytesRead)));
    }

    public static HistoryEntry FromRemediation(RemediationPlan plan, DateTimeOffset savedAt) =>
        Validate(new(Guid.NewGuid(), HistoryKind.Remediation, savedAt, plan.OriginalObservedAt,
            Remediation: new(plan.Recipe.RuleId, plan.OriginalPriority, plan.ReviewedSteps,
                plan.Recipe.Steps.Count, plan.LastRecheck?.Outcome, plan.LastRecheck?.CheckedAt)));

    private static HistoryEntry Validate(HistoryEntry row) =>
        HistorySchema.Valid(row) ? row : throw new ArgumentException("Cannot create a valid reduced summary.");
}
