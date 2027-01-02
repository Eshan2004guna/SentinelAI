using System;
using System.Collections.Generic;
using System.Linq;
using SentinelAI.Core;

namespace SentinelAI.Security;

/// <summary>
/// Pure, local assessment over already collected snapshots. No scanning, external lookup,
/// OS change or automatic remediation. Priorities represent review order, not malware verdicts.
/// </summary>
public static class SecurityAssessmentEngine
{
    public static readonly TimeSpan ManualMaxAge = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan FileMaxAge = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan HealthMaxAge = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan FutureTolerance = TimeSpan.FromMinutes(1);

    public static SecurityAssessment Evaluate(AssessmentInput input, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(input);
        var coverage = new List<AssessmentCoverageRow>();
        var findings = new List<AssessmentFinding>();

        bool Fresh(string module, DateTimeOffset? at, TimeSpan maxAge, string missing)
        {
            if (!at.HasValue)
            {
                coverage.Add(new(module, EvidenceCoverage.Missing, null, missing));
                return false;
            }
            var age = now - at.Value;
            if (age > maxAge || age < -FutureTolerance)
            {
                coverage.Add(new(module, EvidenceCoverage.Stale, at,
                    "Snapshot age is outside the review window. Refresh this module; no current conclusion is inferred."));
                return false;
            }
            return true;
        }

        void Cover(string module, EvidenceCoverage state, DateTimeOffset at, string detail) =>
            coverage.Add(new(module, state, at, detail));

        void Add(string id, string module, ReviewPriority priority, EvidenceKind kind,
            string title, string evidence, string interpretation, string recommendation, DateTimeOffset at) =>
            findings.Add(new(id, module, priority, kind, title, evidence, interpretation, recommendation, at));

        const string defenderModule = "Threat center";
        var defender = input.Defender;
        var defenderFresh = Fresh(defenderModule, defender?.ReadAt, ManualMaxAge,
            "No usable retained Defender read. Open Threat center and refresh.");
        if (defender is not null && !defenderFresh && defender.ThreatsRead)
        {
            int previousActive = defender.Threats.Count(t => t.IsActive == true);
            if (previousActive > 0)
                Add("defender.previous-active", defenderModule, ReviewPriority.Review, EvidenceKind.ProviderReported,
                    "Older snapshot reported active threat records",
                    $"{previousActive:N0} older returned records were marked active.",
                    "This observation is stale; it neither establishes current infection nor confirms that the threat was resolved.",
                    "Open Windows Security, review Protection history and current provider recommendations, then refresh Threat center.",
                    defender.ReadAt);
        }
        if (defenderFresh && defender is not null)
        {
            var status = defender.StatusRead ? defender.Status : null;
            var threats = defender.ThreatsRead ? defender.Threats : Array.Empty<DefenderThreatRecord>();
            var detections = defender.DetectionsRead ? defender.Detections : Array.Empty<DefenderDetectionRecord>();
            int queries = (status is not null ? 1 : 0) + (defender.ThreatsRead ? 1 : 0) + (defender.DetectionsRead ? 1 : 0);
            int active = threats.Count(t => t.IsActive == true);
            int unknownActive = threats.Count(t => !t.IsActive.HasValue);
            int unknownStatusFields = status is null ? 5 : new bool?[]
            {
                status.AntivirusEnabled, status.RealTimeProtectionEnabled, status.AMServiceEnabled,
                status.BehaviorMonitorEnabled, status.AntivirusSignatureOutOfDate
            }.Count(v => !v.HasValue);
            bool incomplete = queries < 3 || unknownStatusFields > 0 || unknownActive > 0 ||
                defender.ThreatsTruncated || defender.DetectionsTruncated;
            Cover(defenderModule, queries == 0 ? EvidenceCoverage.Unavailable :
                incomplete ? EvidenceCoverage.Limited : EvidenceCoverage.Available, defender.ReadAt,
                $"{queries}/3 queries; {threats.Length:N0} threat records; {detections.Length:N0} detection events; "
                + $"{unknownStatusFields} unknown protection fields; {unknownActive} unknown active flags."
                + (defender.ThreatsTruncated || defender.DetectionsTruncated ? " Returned records capped." : ""));

            if (active > 0)
                Add("defender.active", defenderModule, ReviewPriority.UrgentReview, EvidenceKind.ProviderReported,
                    "Defender marks returned records active", $"{active:N0} returned threat records marked active.",
                    "The local Defender provider reported active records at read time. SentinelAI has not independently verified infection or remediation.",
                    "Review Windows Security > Virus & threat protection > Protection history and follow the provider's recommended actions. Do not run or manually delete affected files.",
                    defender.ReadAt);

            if (status is not null)
            {
                var disabled = new List<string>();
                if (status.AntivirusEnabled == false) disabled.Add("antivirus");
                if (status.RealTimeProtectionEnabled == false) disabled.Add("real-time protection");
                if (status.AMServiceEnabled == false) disabled.Add("antimalware service");
                if (status.BehaviorMonitorEnabled == false) disabled.Add("behavior monitoring");
                if (disabled.Count > 0)
                    Add("defender.protection", defenderModule, ReviewPriority.Review, EvidenceKind.ProviderReported,
                        "Defender reports disabled protection fields", $"Reported disabled: {string.Join(", ", disabled)}.",
                        "Defender may be passive or managed by another antivirus product or organization. This is not proof that the device lacks all protection.",
                        "Check the active security provider in Windows Security > Virus & threat protection > Manage providers; consult your administrator if managed. Do not disable existing protection.",
                        defender.ReadAt);
                if (status.AntivirusSignatureOutOfDate == true)
                    Add("defender.intelligence", defenderModule, ReviewPriority.Review, EvidenceKind.ProviderReported,
                        "Defender security intelligence flagged out of date", "AntivirusSignatureOutOfDate = true.",
                        "Defender reports that its security intelligence needs review.",
                        "Open Windows Security protection updates and follow the active provider's update guidance, then refresh.",
                        defender.ReadAt);
            }

            int actionFailures = detections.Count(d => d.ActionSuccess == false);
            if (actionFailures > 0)
                Add("defender.history-action", defenderModule, ReviewPriority.Review, EvidenceKind.ProviderReported,
                    "Recorded detection actions flagged unsuccessful",
                    $"{actionFailures:N0} returned historical events reported ActionSuccess = false.",
                    "Historical provider events may refer to resolved items or retries; they do not prove a current active threat.",
                    "Review each event in Windows Security Protection history and follow current provider guidance.", defender.ReadAt);
        }

        const string fileModule = "Scan center";
        var file = input.Files;
        if (Fresh(fileModule, file?.FinishedAt, FileMaxAge, "No retained approved-scope inventory. Run an inventory if needed.") && file is not null)
        {
            var p = file.Progress;
            bool incomplete = file.Outcome != FileScanOutcome.Completed || p.SkippedEntries > 0 || p.Errors > 0 ||
                p.FilesHashed == 0 || file.Results.Count < p.FilesHashed;
            Cover(fileModule, p.FilesHashed == 0 ? EvidenceCoverage.Limited :
                incomplete ? EvidenceCoverage.Limited : EvidenceCoverage.Available, file.FinishedAt,
                $"{file.Mode} approved scope; {file.Outcome}; {p.FilesHashed:N0} hashed; "
                + $"{p.FilesWithIndicators:N0} with indicators; {p.SkippedEntries:N0} skipped; {p.Errors:N0} errors. "
                + $"{file.Results.Count:N0} observations retained. Not a malware scan.");
            if (p.FilesWithIndicators > 0)
                Add("file.indicators", fileModule, ReviewPriority.Review, EvidenceKind.HeuristicObservation,
                    "File inventory indicators need context", $"{p.FilesWithIndicators:N0} hashed files had configured inventory indicators.",
                    "Filename/byte-prefix observations are heuristic signals and may occur in legitimate files. SHA-256 is a fingerprint, not a malware verdict.",
                    "Review retained observations in Scan center. Verify file origin and use your trusted antivirus for further investigation; do not execute unfamiliar files.",
                    file.FinishedAt);
        }

        const string processModule = "Process explorer";
        var processes = input.Processes;
        if (Fresh(processModule, processes?.CapturedAt, ManualMaxAge, "No retained process snapshot. Refresh Process explorer.") && processes is not null)
        {
            int notices = processes.Entries.Count(p => p.HasResourceNotice);
            int missingMetrics = processes.Entries.Count(p => !p.CpuPercent.HasValue || !p.WorkingSetBytes.HasValue);
            Cover(processModule, processes.Truncated || missingMetrics > 0 || processes.Entries.Count < processes.EnumeratedCount
                ? EvidenceCoverage.Limited : EvidenceCoverage.Available, processes.CapturedAt,
                $"{processes.Entries.Count:N0}/{processes.EnumeratedCount:N0} retained processes; "
                + $"{missingMetrics:N0} rows with missing CPU or memory values. Resource metadata only.");
            if (notices > 0)
                Add("process.resource", processModule, ReviewPriority.Context, EvidenceKind.OperationalContext,
                    "Process resource notices", $"{notices:N0} retained processes met resource notice thresholds.",
                    "CPU or memory usage may be expected for normal software. This is not a threat classification.",
                    "Review process identity and resource usage in Process explorer; avoid terminating processes solely from this notice.",
                    processes.CapturedAt);
        }

        const string networkModule = "Network monitor";
        var network = input.Network;
        if (Fresh(networkModule, network?.CapturedAt, ManualMaxAge, "No retained endpoint snapshot. Refresh Network monitor.") && network is not null)
        {
            int available = (network.Tcp.Available ? 1 : 0) + (network.Udp.Available ? 1 : 0) + (network.AdaptersAvailable ? 1 : 0);
            bool limited = available < 3 || network.Tcp.Truncated || network.Udp.Truncated || network.AdaptersTruncated ||
                network.Adapters.Any(a => !a.BytesReceived.HasValue || !a.BytesSent.HasValue);
            var tcp = network.Tcp.Available ? network.Tcp.Rows : Array.Empty<NetworkEndpoint>();
            var udp = network.Udp.Available ? network.Udp.Rows : Array.Empty<NetworkEndpoint>();
            int wildcardTcp = tcp.Count(r => r.IsWildcardListener);
            int wildcardUdp = udp.Count(r => r.Protocol == "UDP" && r.Observation == "Wildcard UDP binding");
            Cover(networkModule, available == 0 ? EvidenceCoverage.Unavailable : limited ? EvidenceCoverage.Limited :
                EvidenceCoverage.Available, network.CapturedAt,
                $"{available}/3 providers; {tcp.Length:N0} TCP and {udp.Length:N0} UDP rows from available providers. "
                + "No traffic content or reachability test.");
            if (wildcardTcp + wildcardUdp > 0)
                Add("network.wildcards", networkModule, ReviewPriority.Context, EvidenceKind.OperationalContext,
                    "Wildcard network bindings", $"{wildcardTcp:N0} TCP wildcard listeners and {wildcardUdp:N0} wildcard UDP bindings in available rows.",
                    "Wildcard address bindings are common. They do not prove external reachability or malicious communication.",
                    "Review expected application ownership and your trusted firewall settings if unfamiliar. Do not block a connection solely from this observation.",
                    network.CapturedAt);
        }

        const string startupModule = "Startup review";
        var startup = input.Startup;
        if (Fresh(startupModule, startup?.CapturedAt, ManualMaxAge, "No retained startup inventory. Read Startup review.") && startup is not null)
        {
            var usable = startup.Sources.Where(s => s.Available).ToArray();
            var entries = usable.SelectMany(s => s.Rows).ToArray();
            int unresolved = entries.Count(e => !e.CanInspect);
            int tasks = entries.Count(e => e.Category == "Scheduled task");
            bool limited = usable.Length < startup.Sources.Count || usable.Any(s => s.Truncated || s.Skipped > 0)
                || unresolved > 0 || usable.Any(s => s.Category == "Scheduled task");
            Cover(startupModule, usable.Length == 0 ? EvidenceCoverage.Unavailable :
                limited ? EvidenceCoverage.Limited : EvidenceCoverage.Available, startup.CapturedAt,
                $"{usable.Length}/{startup.Sources.Count} inventory sources; {entries.Length:N0} retained entries; "
                + $"{unresolved:N0} unresolved executable candidates; {tasks:N0} basic task rows (no task executable metadata).");
            if (unresolved > 0)
                Add("startup.unresolved", startupModule, ReviewPriority.Context, EvidenceKind.OperationalContext,
                    "Startup target coverage is limited", $"{unresolved:N0} retained entries did not have eligible explicit EXE candidates.",
                    "Unresolved paths include legitimate shortcuts, shared hosts and basic task inventory. Missing path metadata is not malware evidence.",
                    "Review familiar startup entries and provider details in Startup review; do not disable a task or service based only on unresolved metadata.",
                    startup.CapturedAt);
        }

        const string healthModule = "Device health";
        var health = input.Health;
        if (input.HealthPaused)
            coverage.Add(new(healthModule, EvidenceCoverage.Stale, health?.CapturedAt, "Health monitoring is paused; resume for current resource context."));
        else if (Fresh(healthModule, health?.CapturedAt, HealthMaxAge, "No retained health sample.") && health is not null)
        {
            var values = new (string Name, double? Value)[]
            {
                ("CPU", health.CpuPercent), ("RAM", health.MemoryUsedPercent), ("System drive", health.DiskUsedPercent)
            };
            int measured = values.Count(v => v.Value is >= 0 and <= 100);
            var high = values.Where(v => v.Value is >= 90 and <= 100).ToArray();
            Cover(healthModule, measured == 0 ? EvidenceCoverage.Unavailable : measured < values.Length ?
                EvidenceCoverage.Limited : EvidenceCoverage.Available, health.CapturedAt,
                $"{measured}/{values.Length} resource percentages measured. Resource context only.");
            if (high.Length > 0)
                Add("health.resources", healthModule, ReviewPriority.Context, EvidenceKind.OperationalContext,
                    "High resource utilization", string.Join("; ", high.Select(v => $"{v.Name}: {v.Value:F1}%")),
                    "A high resource reading is not evidence of malware and may be temporary.",
                    "Review device health and expected workloads. Recheck before changing running software.", health.CapturedAt);
        }

        return new(now, coverage.ToArray(), findings.OrderBy(f => f.Priority).ThenBy(f => f.Id, StringComparer.Ordinal).ToArray());
    }
}
