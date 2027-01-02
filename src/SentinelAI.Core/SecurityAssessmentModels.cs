using System;
using System.Collections.Generic;
using System.Linq;

namespace SentinelAI.Core;

// Review priorities are policy labels, not calibrated probabilities or malware severity.
public enum ReviewPriority { UrgentReview, Review, Context }
public enum EvidenceKind { ProviderReported, HeuristicObservation, OperationalContext }
public enum EvidenceCoverage { Available, Limited, Unavailable, Missing, Stale }

public sealed record AssessmentInput(
    DefenderSnapshot? Defender,
    FileScanReport? Files,
    ProcessExplorerSnapshot? Processes,
    NetworkSnapshot? Network,
    StartupSnapshot? Startup,
    MonitoringSnapshot? Health,
    bool HealthPaused = false);

public sealed record AssessmentCoverageRow(string Module, EvidenceCoverage Coverage,
    DateTimeOffset? ObservedAt, string Detail);

public sealed record AssessmentFinding(string Id, string Module, ReviewPriority Priority,
    EvidenceKind Kind, string Title, string Evidence, string Interpretation,
    string Recommendation, DateTimeOffset ObservedAt);

public sealed record SecurityAssessment(DateTimeOffset EvaluatedAt,
    IReadOnlyList<AssessmentCoverageRow> Coverage,
    IReadOnlyList<AssessmentFinding> Findings)
{
    public int UsableModules => Coverage.Count(c => c.Coverage is EvidenceCoverage.Available or EvidenceCoverage.Limited);
    public int UrgentCount => Findings.Count(f => f.Priority == ReviewPriority.UrgentReview);
    public int ReviewCount => Findings.Count(f => f.Priority == ReviewPriority.Review);
    public int ContextCount => Findings.Count(f => f.Priority == ReviewPriority.Context);
    public string Headline => UrgentCount > 0 ? "Urgent provider review indicated" :
        ReviewCount > 0 ? "Review recommended" :
        UsableModules == 0 ? "No usable recent evidence" : "No urgent or review findings in evaluated evidence";
}
