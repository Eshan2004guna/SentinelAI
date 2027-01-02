using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Core;
using SentinelAI.Security;
using SentinelAI.Infrastructure;

var now = new DateTimeOffset(2027, 1, 2, 12, 0, 0, TimeSpan.Zero);
var at = now.AddSeconds(-5);
int passed = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    Console.WriteLine("PASS: " + name);
    passed++;
}
bool Throws<T>(Action action) where T : Exception
{
    try { action(); return false; }
    catch (T) { return true; }
}
const string sensitive = "PRIVATE_RAW_PATH_DO_NOT_SAVE";
var finding = new AssessmentFinding("defender.active", "Threat center", ReviewPriority.UrgentReview,
    EvidenceKind.ProviderReported, sensitive, sensitive, sensitive, sensitive, at);
var evidence = new SecurityAssessment(at,
    new[] { new AssessmentCoverageRow("Threat center", EvidenceCoverage.Available, at, sensitive) },
    new[] { finding, finding with { Id = "private.unrecognized" } });
var assessment = HistorySummaryFactory.FromAssessment(evidence, now);
Check(HistorySchema.Valid(assessment) && assessment.Assessment?.Coverage.Count == 6, "Reduced assessment with six coverage labels");
Check(assessment.Assessment!.Urgent == 1 && assessment.Assessment.Usable == 1, "Counts derived from known observations");
Check(!JsonSerializer.Serialize(assessment).Contains(sensitive) && !JsonSerializer.Serialize(assessment).Contains("private.unrecognized"), "Raw evidence and unknown identifiers not retained");
Check(assessment.ObservedAt == at && assessment.SavedAt == now, "Observation and saved timestamps distinct");
var empty = HistorySummaryFactory.FromAssessment(new SecurityAssessment(at, Array.Empty<AssessmentCoverageRow>(), Array.Empty<AssessmentFinding>()), now);
Check(empty.Assessment?.Usable == 0 && HistoryReportFormatter.Disclaimer.Contains("not") && HistorySchema.Valid(empty), "Empty evidence save not a clean verdict");
var report = new FileScanReport(FileScanMode.Custom, at.AddMinutes(-1), at, FileScanOutcome.Limited, sensitive,
    new FileScanProgress(10, 8, 2, 2, 1, 3, 4096),
    new[] { new FileScanObservation(sensitive, 32, at.UtcDateTime, "PRIVATE_HASH", new[] { sensitive }) });
var inventory = HistorySummaryFactory.FromInventory(report, now.AddSeconds(1));
Check(inventory.Inventory?.Hashed == 8 && inventory.Inventory.Outcome == FileScanOutcome.Limited, "File inventory counters and outcome retained");
Check(!JsonSerializer.Serialize(inventory).Contains(sensitive) && !JsonSerializer.Serialize(inventory).Contains("PRIVATE_HASH"), "File paths, limits text and fingerprints omitted");
var workflow = new RemediationSession();
Check(GuidedRemediationEngine.Approve(workflow, evidence, finding.Id, now, true), "Synthetic plan approved");
workflow.MarkNext(finding.Id, now.AddSeconds(1));
var plan = workflow.Find(finding.Id)!;
var remediation = HistorySummaryFactory.FromRemediation(plan, now.AddSeconds(2));
Check(remediation.Remediation?.ReviewedSteps == 1 && remediation.Remediation.Recheck is null, "User-reviewed progress captured without repair verdict");
Check(!JsonSerializer.Serialize(remediation).Contains(sensitive), "Checklist summary excludes raw finding");
Check(!HistorySchema.Valid(assessment with { Id = Guid.Empty }), "Missing record ID rejected");
Check(!HistorySchema.Valid(assessment with { Inventory = inventory.Inventory }), "Mixed-kind payload rejected");
Check(!HistorySchema.Valid(assessment with { ObservedAt = now.AddHours(1) }), "Future observation relative to saved time rejected");
Check(!HistorySchema.Valid(assessment with { Assessment = assessment.Assessment with { Coverage = new[] { new AssistantCoverageSummary(sensitive, "Available") } } }), "Unknown coverage schema rejected");
Check(!HistorySchema.Valid(inventory with { Inventory = inventory.Inventory! with { WithIndicators = 99 } }), "Impossible inventory count rejected");
Check(!HistorySchema.Valid(remediation with { Remediation = remediation.Remediation! with { RuleId = sensitive } }), "Unknown remediation label rejected");
Check(HistoryReportFormatter.CsvCell("=SUM(1,2)") == "\"'=SUM(1,2)\"", "CSV formula neutralization");
Check(HistoryReportFormatter.CsvCell("a\"b") == "\"a\"\"b\"", "CSV quotes escaped");
string csv = HistoryReportFormatter.Csv(new[] { assessment, inventory, remediation });
string html = HistoryReportFormatter.Html(new[] { assessment, inventory, remediation });
Check(csv.Contains("Saved UTC") && csv.Contains("File inventory") && !csv.Contains(sensitive), "Reduced CSV export");
Check(html.Contains("<table>") && html.Contains("user-reviewed") && !html.Contains(sensitive) && !html.Contains("<script"), "Self-contained text-only HTML report");
Check(!HistoryReportFormatter.Csv(new[] { assessment with { Id = Guid.Empty } }).Contains("Urgent review 1"), "Invalid summary excluded from export");

string dir = Path.Combine(Path.GetTempPath(), "SentinelAI-History-Smoke-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(dir);
try
{
    string path = Path.Combine(dir, "history.db");
    var store = new SqliteHistoryStore(path);
    Check(store.Read().Records.Count == 0 && !File.Exists(path), "Reading missing history does not create database");
    store.Save(assessment);
    store.Save(inventory);
    store.Save(remediation);
    Check(File.Exists(path) && System.Text.Encoding.ASCII.GetString(File.ReadAllBytes(path), 0, 15) == "SQLite format 3", "Actual SQLite database created");
    var reopened = new SqliteHistoryStore(path);
    var read = reopened.Read();
    Check(read.Records.Count == 3 && read.InvalidRows == 0 && read.Records[0].Id == remediation.Id, "Records persist across store instances in newest-first order");
    Check(read.Records.Single(r => r.Id == assessment.Id).Assessment?.Urgent == 1, "Typed summary round trip");
    Check(!System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(path)).Contains(sensitive), "Fixture sensitive marker absent from stored database");
    Check(Throws<ArgumentException>(() => store.Save(inventory with { Inventory = inventory.Inventory! with { Hashed = -1 } })), "Store refuses invalid payload");
    Check(Throws<SqliteException>(() => store.Save(assessment)) && store.Read().Records.Count == 3, "Duplicate ID transaction rejected without destroying records");
    Check(store.Remove(inventory.Id) && !store.Remove(inventory.Id) && store.Read().Records.Count == 2, "Remove only selected ID");
    // Insert a deliberately invalid row into disposable test fixture to exercise validation on read.
    using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString()))
    {
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO history(id,saved_utc,payload) VALUES('invalid','9999-01-01','{}');";
        command.ExecuteNonQuery();
    }
    read = store.Read();
    Check(read.InvalidRows == 1 && read.Records.Count == 2, "Invalid imported row excluded and counted");
    Check(store.Clear() == 3 && store.Read().Records.Count == 0 && store.Read().InvalidRows == 0, "Clear includes invalid rows and preserves usable database");
    Console.WriteLine("Testing bounded retention with 251 local synthetic summary inserts…");
    Guid oldest = Guid.Empty;
    Guid newest = Guid.Empty;
    for (int n = 0; n <= HistorySchema.MaxRecords; n++)
    {
        var row = empty with { Id = Guid.NewGuid(), SavedAt = now.AddMinutes(n) };
        if (n == 0) oldest = row.Id;
        if (n == HistorySchema.MaxRecords) newest = row.Id;
        store.Save(row);
    }
    read = store.Read();
    Check(read.Records.Count == HistorySchema.MaxRecords && read.Records[0].Id == newest &&
        read.Records.All(r => r.Id != oldest), "Retention cap prunes oldest saved summary");
    Check(store.Clear() == HistorySchema.MaxRecords, "Bounded database can be cleared");
    string foreign = Path.Combine(dir, "foreign.db");
    using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = foreign, Pooling = false }.ToString()))
    {
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA user_version=99;";
        command.ExecuteNonQuery();
    }
    var other = new SqliteHistoryStore(foreign);
    Check(Throws<InvalidDataException>(() => other.Save(assessment)) && Throws<InvalidDataException>(() => other.Read()), "Unknown schema rejected without overwriting");
}
finally
{
    Directory.Delete(dir, recursive: true);
}
Console.WriteLine($"All {passed} history smoke checks passed. Only disposable synthetic SQLite data was used.");
