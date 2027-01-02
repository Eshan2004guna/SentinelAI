using SentinelAI.Core;
using SentinelAI.Security;

var now = new DateTimeOffset(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
var empty = new AssessmentInput(null, null, null, null, null, null);
var status = new DefenderProtectionStatus
{
    AntivirusEnabled = true, RealTimeProtectionEnabled = true,
    AMServiceEnabled = true, BehaviorMonitorEnabled = true,
    AntivirusSignatureOutOfDate = false
};
var cleanProvider = new DefenderSnapshot
{
    SchemaVersion = 1, ReadAt = now, StatusRead = true, Status = status,
    ThreatsRead = true, DetectionsRead = true
};
var active = cleanProvider with
{
    Threats = new[] { new DefenderThreatRecord { IsActive = true } }
};
int passed = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    passed++;
    Console.WriteLine("PASS: " + name);
}
SecurityAssessment Evaluate(AssessmentInput input) => SecurityAssessmentEngine.Evaluate(input, now);
EvidenceCoverage Coverage(SecurityAssessment assessment, string module) =>
    assessment.Coverage.Single(c => c.Module == module).Coverage;

var result = Evaluate(empty);
Check(result.Coverage.Count == 6 && result.Coverage.All(c => c.Coverage == EvidenceCoverage.Missing), "Missing data reported for all six modules");
Check(result.UsableModules == 0 && result.Findings.Count == 0 && result.Headline == "No usable recent evidence", "No evidence is not a safe verdict");
result = Evaluate(empty with { Defender = cleanProvider });
Check(Coverage(result, "Threat center") == EvidenceCoverage.Available && result.UsableModules == 1, "Available provider within scope");
Check(result.Findings.Count == 0 && result.Headline == "No urgent or review findings in evaluated evidence", "No fabricated provider findings or safe verdict");
result = Evaluate(empty with { Defender = active });
Check(result.UrgentCount == 1 && result.Findings.Single().Kind == EvidenceKind.ProviderReported, "Active provider records prompt urgent review");
result = Evaluate(empty with { Defender = active with { StatusRead = false, ThreatsRead = false, DetectionsRead = false } });
Check(Coverage(result, "Threat center") == EvidenceCoverage.Unavailable && result.Findings.Count == 0, "Unavailable provider rows not used");
result = Evaluate(empty with { Defender = cleanProvider with { Threats = new[] { new DefenderThreatRecord() }, DetectionsRead = false } });
Check(Coverage(result, "Threat center") == EvidenceCoverage.Limited && result.UrgentCount == 0, "Unknown active status and missing query remain partial");
var disabled = cleanProvider with
{
    Status = status with { AntivirusEnabled = false, RealTimeProtectionEnabled = false, AntivirusSignatureOutOfDate = true },
    Detections = new[] { new DefenderDetectionRecord { ActionSuccess = false } }
};
result = Evaluate(empty with { Defender = disabled });
Check(result.UrgentCount == 0 && result.ReviewCount == 3, "Disabled fields, stale intelligence and historical unsuccessful action remain review");
Check(result.Findings.Single(f => f.Id == "defender.protection").Interpretation.Contains("another antivirus"), "Disabled Defender does not establish absence of other protection");
result = Evaluate(empty with { Defender = active with { ReadAt = now.AddMinutes(-16) } });
Check(Coverage(result, "Threat center") == EvidenceCoverage.Stale && result.UrgentCount == 0 && result.ReviewCount == 1, "Stale active report retained only as historical review");
result = Evaluate(empty with { Defender = cleanProvider with { ReadAt = now.AddMinutes(-16) } });
Check(result.UsableModules == 0 && result.Findings.Count == 0, "Stale clean report cannot imply present safety");
result = Evaluate(empty with { Defender = cleanProvider with { ReadAt = now.AddMinutes(2) } });
Check(Coverage(result, "Threat center") == EvidenceCoverage.Stale, "Out-of-window future timestamp rejected");

var observation = new FileScanObservation(@"C:\Example\sample.bin", 10, now.UtcDateTime,
    new string('A', 64), new[] { "Synthetic inventory indicator" });
var file = new FileScanReport(FileScanMode.Custom, now.AddSeconds(-2), now,
    FileScanOutcome.Completed, null, new FileScanProgress(1, 1, 0, 0, 0, 1, 10), new[] { observation });
result = Evaluate(empty with { Files = file });
Check(result.ReviewCount == 1 && result.UrgentCount == 0 && result.Findings.Single().Kind == EvidenceKind.HeuristicObservation, "File indicators never become confirmed malware");
Check(Coverage(result, "Scan center") == EvidenceCoverage.Available, "Completed bounded inventory coverage");
result = Evaluate(empty with { Files = file with { Outcome = FileScanOutcome.Cancelled } });
Check(Coverage(result, "Scan center") == EvidenceCoverage.Limited, "Cancelled inventory remains limited");
result = Evaluate(empty with { Files = file with { Results = Array.Empty<FileScanObservation>() } });
Check(Coverage(result, "Scan center") == EvidenceCoverage.Limited, "Retained-row cap is visible");
var process = new ProcessExplorerSnapshot(now, 1, false,
    new[] { new ProcessExplorerEntry(123, "example", 1, 30, 60_000_000) });
result = Evaluate(empty with { Processes = process });
Check(result.ContextCount == 1 && result.ReviewCount == 0 && result.UrgentCount == 0, "Resource notice is context only");
result = Evaluate(empty with { Processes = process with { Entries = new[] { new ProcessExplorerEntry(123, "example", 1, null, null) } } });
Check(Coverage(result, "Process explorer") == EvidenceCoverage.Limited && result.Findings.Count == 0, "Missing process metrics do not generate findings");
var tcp = new NetworkEndpointQuery { Available = true, Rows = new[] { new NetworkEndpoint { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 1234, State = "Listen" } } };
var udp = new NetworkEndpointQuery { Available = true, Rows = new[] { new NetworkEndpoint { Protocol = "UDP", LocalAddress = "::", LocalPort = 1234 } } };
var network = new NetworkSnapshot(now, tcp, udp, true, false, Array.Empty<NetworkAdapterReading>(), null);
result = Evaluate(empty with { Network = network });
Check(result.ContextCount == 1 && result.UrgentCount == 0 && result.Findings.Single().Evidence.Contains("1 TCP") && result.Findings.Single().Evidence.Contains("1 wildcard UDP"), "Wildcard bindings remain operational context");
result = Evaluate(empty with { Network = network with { Tcp = tcp with { Available = false }, Udp = udp with { Available = false }, AdaptersAvailable = false } });
Check(Coverage(result, "Network monitor") == EvidenceCoverage.Unavailable && result.Findings.Count == 0, "Unavailable network providers do not supply evidence");
var startup = new StartupSnapshot(now, new[] { new StartupSource("Tasks", "Scheduled task", true, false, 0,
    new[] { new StartupEntry("Scheduled task", "Example", "Local", "Ready", null, "Basic inventory") }) });
result = Evaluate(empty with { Startup = startup });
Check(Coverage(result, "Startup review") == EvidenceCoverage.Limited && result.ContextCount == 1 && result.ReviewCount == 0, "Basic scheduled task metadata remains limited context");
result = Evaluate(empty with { Startup = startup with { Sources = new[] { startup.Sources[0] with { Available = false } } } });
Check(Coverage(result, "Startup review") == EvidenceCoverage.Unavailable && result.Findings.Count == 0, "Unavailable startup rows ignored");
var health = new MonitoringSnapshot(now, 91, 1000, 50, "C:", 1000, 100, TimeSpan.FromMinutes(5), 1, Array.Empty<ProcessReading>());
result = Evaluate(empty with { Health = health });
Check(result.ContextCount == 1 && result.ReviewCount == 0 && Coverage(result, "Device health") == EvidenceCoverage.Available, "High health readings only operational context");
result = Evaluate(empty with { Health = health, HealthPaused = true });
Check(Coverage(result, "Device health") == EvidenceCoverage.Stale && result.Findings.Count == 0, "Paused health is stale");
result = Evaluate(empty with { Health = health with { CapturedAt = now.AddSeconds(-31) } });
Check(Coverage(result, "Device health") == EvidenceCoverage.Stale && result.Findings.Count == 0, "Health freshness window");
var all = empty with { Defender = disabled with { Threats = active.Threats }, Files = file, Processes = process, Network = network, Startup = startup, Health = health };
result = Evaluate(all);
Check(result.UsableModules == 6 && result.UrgentCount == 1 && result.ReviewCount == 4 && result.ContextCount == 4, "Cross-module counts are consistent");
Check(result.Findings.Select(f => f.Priority).SequenceEqual(result.Findings.Select(f => f.Priority).OrderBy(p => p)) &&
    result.Findings.Select(f => f.Id).Distinct().Count() == result.Findings.Count, "Priorities sorted and finding IDs distinct");
Check(result.Findings.SequenceEqual(Evaluate(all).Findings) && result.Coverage.SequenceEqual(Evaluate(all).Coverage), "Pure deterministic assessment at identical time");
Console.WriteLine($"All {passed} synthetic assessment checks passed.");
