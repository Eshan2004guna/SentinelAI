using System;
using System.Collections.Generic;
using System.Linq;
using SentinelAI.Core;

namespace SentinelAI.Security;

/// <summary>A session-only checklist of user-reported review progress, not a repair log.</summary>
public sealed class RemediationPlan
{
    public RemediationRecipe Recipe { get; }
    public ReviewPriority OriginalPriority { get; }
    public DateTimeOffset OriginalObservedAt { get; }
    public DateTimeOffset ApprovedAt { get; }
    public int ReviewedSteps { get; private set; }
    public DateTimeOffset? LastReviewedAt { get; private set; }
    public DateTimeOffset? ChecklistCompletedAt { get; private set; }
    public RemediationRecheck? LastRecheck { get; private set; }
    public bool ChecklistComplete => ReviewedSteps == Recipe.Steps.Count;
    public string? NextStep => ChecklistComplete ? null : Recipe.Steps[ReviewedSteps];

    internal RemediationPlan(RemediationRecipe recipe, ReviewPriority priority,
        DateTimeOffset originalObservedAt, DateTimeOffset approvedAt) =>
        (Recipe, OriginalPriority, OriginalObservedAt, ApprovedAt) =
        (recipe, priority, originalObservedAt, approvedAt);

    internal bool MarkNext(DateTimeOffset now)
    {
        if (ChecklistComplete || now < ApprovedAt || (LastReviewedAt is { } last && now < last)) return false;
        ReviewedSteps++;
        LastReviewedAt = now;
        if (ChecklistComplete) ChecklistCompletedAt = now;
        LastRecheck = null;
        return true;
    }

    internal void StoreRecheck(RemediationRecheck recheck) => LastRecheck = recheck;
}

// The workflow owns session state; provider assessment is passed in by the caller.
// No arbitrary commands, file paths, actions, or AI output accepted as a plan.
public sealed class RemediationSession
{
    private readonly Dictionary<string, RemediationPlan> _plans = new(StringComparer.Ordinal);
    public IReadOnlyList<RemediationPlan> Plans => _plans.Values.ToArray();
    public RemediationPlan? Find(string? ruleId) =>
        ruleId is not null && _plans.TryGetValue(ruleId, out var plan) ? plan : null;

    internal bool TryApprove(RemediationRecipe recipe, AssessmentFinding observation, DateTimeOffset now, bool approved)
    {
        if (!approved || recipe is null || observation is null || recipe.Steps.Count == 0 ||
            recipe.RuleId != observation.Id || recipe.Module != observation.Module ||
            now < observation.ObservedAt || _plans.ContainsKey(recipe.RuleId)) return false;
        _plans.Add(recipe.RuleId, new RemediationPlan(recipe, observation.Priority, observation.ObservedAt, now));
        return true;
    }

    public bool MarkNext(string id, DateTimeOffset now) => Find(id)?.MarkNext(now) == true;

    public bool Reset(string id, bool confirmed) => confirmed && _plans.Remove(id);

    internal void RecordRecheck(string id, RemediationRecheck outcome)
    {
        if (Find(id) is { } plan) plan.StoreRecheck(outcome);
    }
}

/// <summary>Fixed defensive review checklists and conservative snapshot comparison; never executes changes.</summary>
public static class GuidedRemediationEngine
{
    private static RemediationRecipe Recipe(string id, string module, string title, string caution,
        bool security, params string[] steps) =>
        new(id, module, title, caution, Array.AsReadOnly(steps), security);

    private static readonly RemediationRecipe[] Recipes =
    {
        Recipe("defender.active", "Threat center", "Review active Defender records",
            "This is a provider report, not independent confirmation. Do not open affected items or manually delete files; follow the trusted provider's current recommendation.", true,
            "Read the reported records in Threat center and identify whether the active provider is Microsoft Defender.",
            "Open Windows Security, review Protection history and follow only the provider's recommended action. If you cannot access details or this is a managed device, ask the administrator.",
            "After the provider finishes its requested action, review its current status. Do not choose Allow or Restore for unknown items."),
        Recipe("defender.previous-active", "Threat center", "Review older active records",
            "An old report does not establish current infection or resolution; never infer either from the historical record.", true,
            "Refresh Threat center to obtain current provider data.",
            "Review Protection history in Windows Security; follow current trusted provider guidance and consult an administrator if necessary.",
            "Confirm you have reviewed the current provider status, including any actions still pending."),
        Recipe("defender.protection", "Threat center", "Review protection status",
            "Another trusted antivirus or organization policy may explain disabled Defender fields. Do not disable existing protection or force changes to managed settings.", true,
            "Review the provider flags and running mode in Threat center.",
            "Open Windows Security and inspect the active security provider. If protection appears missing or unhealthy, use that provider's setup guidance or contact your administrator.",
            "Review the provider's current protection status; do not change organization-managed settings."),
        Recipe("defender.intelligence", "Threat center", "Review security intelligence updates",
            "Only a trusted provider can update its own security intelligence; an update is not a device-wide malware verdict.", true,
            "Check which antivirus product is currently active.",
            "If Defender is active, open Virus & threat protection > Protection updates and check for updates in Windows Security. Otherwise use the active provider's own update UI.",
            "Wait for the provider to report its update status and review any errors with the administrator or provider support."),
        Recipe("defender.history-action", "Threat center", "Review recorded unsuccessful actions",
            "Historical events may refer to earlier attempts, retries or resolved items. A missing historical event is not proof of remediation.", true,
            "Review existing detection records and the provider's current status in Threat center.",
            "Open Protection history, review the relevant event and follow current provider recommendations if action is still requested.",
            "If an action remains unsuccessful, consult the trusted provider or administrator rather than manually deleting files."),
        Recipe("file.indicators", "Scan center", "Review file inventory indicators",
            "Filename or byte-prefix indicators alone do not prove malware. Inventory scope may differ between runs; an absent indicator does not establish remediation.", true,
            "Inspect the indicator details and retained approved file scope without opening or executing unfamiliar files.",
            "Verify the file's origin and expected publisher. If concerned, use your trusted antivirus application's own scan UI on the approved item.",
            "Review the trusted provider's scan result. If repeating SentinelAI inventory, choose the same approved scope when possible."),
        Recipe("process.resource", "Process explorer", "Review process resource notices",
            "High CPU or memory usage is not malware evidence. Do not end an unknown or system process solely because it consumes resources.", false,
            "Review the process snapshot, CPU and memory usage, and expected workload.",
            "Use the existing executable inspection feature for an unfamiliar eligible process, or consult the software publisher. Do not execute the file for testing.",
            "Compare another process snapshot after the workload stabilizes."),
        Recipe("network.wildcards", "Network monitor", "Review wildcard bindings",
            "A wildcard listener or UDP binding does not prove external reachability, attack or malware. Do not block or modify network settings based solely on it.", true,
            "Review local endpoint observations and any available process association.",
            "Confirm which expected applications need the observed bindings. If uncertain, consult the application publisher or administrator.",
            "Review Firewall & network protection in Windows Security if needed; keep trusted protections enabled and refresh the endpoint inventory."),
        Recipe("startup.unresolved", "Startup review", "Review startup metadata gaps",
            "Unresolved startup paths and limited scheduled-task metadata often have legitimate explanations. Do not disable services or tasks based on missing metadata alone.", false,
            "Review the source list and which entries lack eligible explicit executable paths.",
            "Compare the registration with expected Windows or installed application components. Ask the administrator about unfamiliar entries.",
            "Refresh startup inventory and review source coverage, skipped entries and metadata limits."),
        Recipe("health.resources", "Device health", "Review resource utilization",
            "A temporary high resource reading is performance context, not a malware verdict.", false,
            "Review CPU, memory and disk metrics and expected running workloads.",
            "Use Process explorer or Windows Task Manager to understand which familiar applications are using resources. Save your work before closing any familiar applications normally.",
            "Allow the workload to stabilize and review a new Device health sample.")
    };

    public static RemediationRecipe? GetRecipe(string? ruleId) =>
        Recipes.FirstOrDefault(r => r.RuleId == ruleId);

    public static IReadOnlyList<AssessmentFinding> Candidates(SecurityAssessment assessment) =>
        assessment.Findings.Where(f => GetRecipe(f.Id) is { } recipe && recipe.Module == f.Module &&
            Enum.IsDefined(f.Priority) && Enum.IsDefined(f.Kind))
            .GroupBy(f => f.Id).Select(g => g.First())
            .OrderBy(f => f.Priority).ThenBy(f => f.Id, StringComparer.Ordinal).ToArray();

    public static bool Approve(RemediationSession session, SecurityAssessment assessment, string ruleId,
        DateTimeOffset now, bool approved)
    {
        if (!approved || GetRecipe(ruleId) is not { } recipe) return false;
        var finding = Candidates(assessment).FirstOrDefault(f => f.Id == ruleId);
        if (finding is null || finding.ObservedAt > now) return false;
        // Re-evaluated assessment is required; an explicitly historical active record remains a review candidate.
        var coverage = assessment.Coverage.FirstOrDefault(c => c.Module == recipe.Module);
        if (coverage is null || !coverage.ObservedAt.HasValue || coverage.ObservedAt.Value != finding.ObservedAt) return false;
        if (ruleId != "defender.previous-active" && !Fresh(coverage, now)) return false;
        if (ruleId == "defender.previous-active" && coverage.Coverage != EvidenceCoverage.Stale) return false;
        return session.TryApprove(recipe, finding, now, approved);
    }

    private static bool Fresh(AssessmentCoverageRow row, DateTimeOffset now)
    {
        if (row.Coverage is not (EvidenceCoverage.Available or EvidenceCoverage.Limited) || row.ObservedAt is not { } observed)
            return false;
        var age = now - observed;
        var limit = row.Module == "Device health" ? SecurityAssessmentEngine.HealthMaxAge :
            row.Module == "Scan center" ? SecurityAssessmentEngine.FileMaxAge : SecurityAssessmentEngine.ManualMaxAge;
        return age >= TimeSpan.Zero && age <= limit;
    }

    public static RemediationRecheck Verify(RemediationPlan plan, SecurityAssessment current, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(current);
        RemediationRecheck Result(RecheckOutcome outcome, DateTimeOffset? at, string message) => new(outcome, now, at, message);

        if (!plan.ChecklistComplete || !plan.ChecklistCompletedAt.HasValue)
            return Result(RecheckOutcome.ChecklistIncomplete, null, "Complete the user-reviewed checklist before requesting a comparison.");
        var coverage = current.Coverage.FirstOrDefault(c => c.Module == plan.Recipe.Module);
        if (coverage is null || !Fresh(coverage, now) || coverage.ObservedAt is not { } observed)
            return Result(RecheckOutcome.NeedsFreshData, coverage?.ObservedAt,
                "No fresh usable snapshot from this source. Refresh the original module. Missing, stale or unavailable evidence cannot show resolution.");
        if (observed <= plan.OriginalObservedAt || observed <= plan.ChecklistCompletedAt.Value)
            return Result(RecheckOutcome.NeedsFreshData, observed,
                "The source snapshot must be newer than the original observation and the last user-reviewed step. Refresh the original source after the checklist.");

        string id = plan.Recipe.RuleId;
        bool present = current.Findings.Any(f => f.Module == plan.Recipe.Module && f.ObservedAt == observed &&
            (f.Id == id || (id == "defender.previous-active" && f.Id == "defender.active")));
        if (present)
            return Result(RecheckOutcome.StillObserved, observed,
                "The same rule (or current active Defender rule for an older active observation) is present in the newer snapshot. Review provider guidance or expected operational context; this is not proof of a failed repair.");
        if (coverage.Coverage == EvidenceCoverage.Limited)
            return Result(RecheckOutcome.InconclusiveCoverage, observed,
                "The newer snapshot has limited coverage. Absence of a returned rule is inconclusive; do not infer resolution.");
        if (id == "file.indicators")
            return Result(RecheckOutcome.DifferentOrUnknownScope, observed,
                "The file inventory report cannot establish identical approved scope between runs. Compare scope and trusted antivirus results manually; no resolution is inferred.");
        var message = id == "defender.history-action" ?
            "The historical rule was not returned in the newer snapshot. Events may age out or be omitted. Review current provider status; this does not verify a repair." :
            "The rule was not observed in this newer available snapshot within the module's scope. This does not establish malware removal, complete coverage or device safety.";
        return Result(RecheckOutcome.NotObservedInNewSnapshot, observed, message);
    }

    public static RemediationRecheck? Recheck(RemediationSession session, string id, SecurityAssessment current, DateTimeOffset now)
    {
        if (session.Find(id) is not { } plan) return null;
        var result = Verify(plan, current, now);
        session.RecordRecheck(id, result);
        return result;
    }
}
