using SentinelAI.Core;
using SentinelAI.Security;

var now = new DateTimeOffset(2027, 1, 2, 12, 0, 0, TimeSpan.Zero);
var observed = now.AddMinutes(-1);
int passed = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    Console.WriteLine("PASS: " + name);
    passed++;
}
AssessmentFinding Finding(string id, string module, DateTimeOffset at, ReviewPriority priority = ReviewPriority.Review) =>
    new(id, module, priority, EvidenceKind.ProviderReported, "Untrusted test title", "PRIVATE_PATH", "PRIVATE_DATA", "UNTRUSTED ACTION", at);
SecurityAssessment Snapshot(string module, EvidenceCoverage coverage, DateTimeOffset? at, params AssessmentFinding[] findings) =>
    new(now, new[] { new AssessmentCoverageRow(module, coverage, at, "synthetic") }, findings);
var active = Finding("defender.active", "Threat center", observed, ReviewPriority.UrgentReview);
var protection = Finding("defender.protection", "Threat center", observed);
var unknown = Finding("untrusted.rule", "Threat center", observed);
var wrongSource = active with { Module = "Scan center" };
var initial = Snapshot("Threat center", EvidenceCoverage.Available, observed, protection, active, unknown, wrongSource, active);
var candidates = GuidedRemediationEngine.Candidates(initial);
Check(candidates.Count == 2 && candidates[0].Id == "defender.active", "Known observations only, deduplicated and ordered by review priority");
Check(GuidedRemediationEngine.GetRecipe("untrusted.rule") is null, "Unknown rule cannot supply a checklist");
string[] ids = { "defender.active", "defender.previous-active", "defender.protection", "defender.intelligence",
    "defender.history-action", "file.indicators", "process.resource", "network.wildcards", "startup.unresolved", "health.resources" };
Check(ids.All(id => GuidedRemediationEngine.GetRecipe(id) is { Steps.Count: 3 }), "All ten assessment rules have three manual review steps");
Check(!GuidedRemediationEngine.GetRecipe(active.Id)!.Steps.Any(s => s.Contains("PRIVATE") || s.Contains("UNTRUSTED")), "Raw evidence and untrusted advice are not checklist instructions");

var session = new RemediationSession();
Check(!session.MarkNext(active.Id, now), "No progress before plan approval");
Check(!GuidedRemediationEngine.Approve(session, initial, active.Id, now, false) && session.Plans.Count == 0, "Explicit approval required");
Check(!GuidedRemediationEngine.Approve(session, initial, unknown.Id, now, true), "Unknown rule approval rejected");
Check(!GuidedRemediationEngine.Approve(session, Snapshot("Threat center", EvidenceCoverage.Available, observed, wrongSource), active.Id, now, true), "Wrong source approval rejected");
Check(!GuidedRemediationEngine.Approve(session, Snapshot("Threat center", EvidenceCoverage.Missing, null, active), active.Id, now, true), "Missing coverage cannot approve current rule");
Check(!GuidedRemediationEngine.Approve(session, Snapshot("Threat center", EvidenceCoverage.Stale, observed, active), active.Id, now, true), "Stale current rule approval rejected");
var future = active with { ObservedAt = now.AddMinutes(1) };
Check(!GuidedRemediationEngine.Approve(session, Snapshot("Threat center", EvidenceCoverage.Available, future.ObservedAt, future), active.Id, now, true), "Future observation cannot approve");
Check(GuidedRemediationEngine.Approve(session, initial, active.Id, now, true), "Known current observation approved");
Check(!GuidedRemediationEngine.Approve(session, initial, active.Id, now, true), "Duplicate approval does not reset progress");
var plan = session.Find(active.Id)!;
Check(plan.ReviewedSteps == 0 && plan.NextStep == plan.Recipe.Steps[0], "New plan starts at first step");
Check(GuidedRemediationEngine.Recheck(session, active.Id, initial, now)?.Outcome == RecheckOutcome.ChecklistIncomplete, "Incomplete checklist cannot be verified");
Check(!session.MarkNext(active.Id, now.AddSeconds(-1)), "Time before approval rejected");
Check(session.MarkNext(active.Id, now.AddSeconds(1)) && plan.ReviewedSteps == 1 && plan.LastRecheck is null, "Review advances one step and clears old comparison");
Check(!session.MarkNext(active.Id, now), "Time before last step rejected");
Check(session.MarkNext(active.Id, now.AddSeconds(2)) && session.MarkNext(active.Id, now.AddSeconds(3)) &&
    plan.ChecklistComplete && plan.ChecklistCompletedAt == now.AddSeconds(3), "Checklist completion time stored");
Check(!session.MarkNext(active.Id, now.AddSeconds(4)) && plan.ReviewedSteps == 3, "Cannot advance beyond checklist");
var later = now.AddSeconds(10);
var afterChecklist = now.AddSeconds(4);
Check(GuidedRemediationEngine.Verify(plan, initial, later).Outcome == RecheckOutcome.NeedsFreshData, "Original snapshot is not a follow-up");
Check(GuidedRemediationEngine.Verify(plan, Snapshot("Threat center", EvidenceCoverage.Available, plan.ChecklistCompletedAt), later).Outcome == RecheckOutcome.NeedsFreshData, "Same-time source read is not newer than last step");
Check(GuidedRemediationEngine.Verify(plan, Snapshot("Threat center", EvidenceCoverage.Unavailable, afterChecklist), later).Outcome == RecheckOutcome.NeedsFreshData, "Unavailable source cannot verify review");
Check(GuidedRemediationEngine.Verify(plan, Snapshot("Threat center", EvidenceCoverage.Available, later.AddSeconds(1)), later).Outcome == RecheckOutcome.NeedsFreshData, "Future source read cannot verify review");
var present = Snapshot("Threat center", EvidenceCoverage.Limited, afterChecklist, active with { ObservedAt = afterChecklist });
Check(GuidedRemediationEngine.Verify(plan, present, later).Outcome == RecheckOutcome.StillObserved, "New positive observation retained despite limited coverage");
Check(GuidedRemediationEngine.Verify(plan, Snapshot("Threat center", EvidenceCoverage.Limited, afterChecklist), later).Outcome == RecheckOutcome.InconclusiveCoverage, "Limited negative evidence remains inconclusive");
var absence = GuidedRemediationEngine.Recheck(session, active.Id, Snapshot("Threat center", EvidenceCoverage.Available, afterChecklist), later);
Check(absence?.Outcome == RecheckOutcome.NotObservedInNewSnapshot && absence.Explanation.Contains("does not establish") && plan.LastRecheck == absence, "Fresh absence carefully labeled and comparison stored");
Check(!session.Reset(active.Id, false) && session.Find(active.Id) is not null, "Reset requires confirmation");
Check(session.Reset(active.Id, true) && session.Find(active.Id) is null, "Confirmed reset removes only session plan");
Check(GuidedRemediationEngine.Recheck(session, active.Id, initial, now) is null, "No comparison for nonexistent plan");

RemediationPlan Completed(string id, string module, EvidenceCoverage state, DateTimeOffset old)
{
    var item = Finding(id, module, old);
    var s = new RemediationSession();
    if (!GuidedRemediationEngine.Approve(s, Snapshot(module, state, old, item), id, now, true))
        throw new Exception("Could not approve synthetic plan");
    for (int i = 1; i <= 3; i++) if (!s.MarkNext(id, now.AddSeconds(i))) throw new Exception("Synthetic progress failed");
    return s.Find(id)!;
}
var historic = Completed("defender.previous-active", "Threat center", EvidenceCoverage.Stale, now.AddHours(-1));
Check(GuidedRemediationEngine.Verify(historic, present, later).Outcome == RecheckOutcome.StillObserved, "Older active rule recognizes current active provider record");
var file = Completed("file.indicators", "Scan center", EvidenceCoverage.Available, observed);
Check(GuidedRemediationEngine.Verify(file, Snapshot("Scan center", EvidenceCoverage.Available, afterChecklist), later).Outcome == RecheckOutcome.DifferentOrUnknownScope, "File absence cannot establish identical inventory scope");
var history = Completed("defender.history-action", "Threat center", EvidenceCoverage.Available, observed);
Check(GuidedRemediationEngine.Verify(history, Snapshot("Threat center", EvidenceCoverage.Available, afterChecklist), later).Explanation.Contains("age out"), "Historical disappearance caveat");
var health = Completed("health.resources", "Device health", EvidenceCoverage.Available, now.AddSeconds(-1));
Check(GuidedRemediationEngine.Verify(health, Snapshot("Device health", EvidenceCoverage.Available, afterChecklist), now.AddMinutes(2)).Outcome == RecheckOutcome.NeedsFreshData, "Health snapshot freshness window respected");
Check(GuidedRemediationEngine.Verify(historic, Snapshot("Device health", EvidenceCoverage.Available, afterChecklist), later).Outcome == RecheckOutcome.NeedsFreshData, "Other module does not verify original observation");
Console.WriteLine($"All {passed} synthetic remediation checks passed. No operating system changes were performed.");
