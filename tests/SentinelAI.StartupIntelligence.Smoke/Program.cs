using System.Security.Cryptography;
using System.Text.Json;
using SentinelAI.Core;
using SentinelAI.Infrastructure;

static void Check(bool condition, string message)
{
    if (!condition) throw new Exception("FAIL: " + message);
    Console.WriteLine("PASS: " + message);
}

Check(StartupTarget.FromCommand(""" "C:\Program Files\Example\app.exe" --example """) ==
    @"C:\Program Files\Example\app.exe", "Quoted executable candidate");
Check(StartupTarget.FromCommand(@"C:\Example\app.exe --example") == @"C:\Example\app.exe",
    "Unquoted explicit executable token");
Check(StartupTarget.FromCommand(@"C:\Program Files\Example\app.exe") is null,
    "Ambiguous unquoted path not guessed");
Check(StartupTarget.FromPath(@"C:\Program Files\Example\app.exe") == @"C:\Program Files\Example\app.exe",
    "Separate direct executable field may contain spaces");
Check(StartupTarget.FromCommand(@"app.exe --example") is null &&
    StartupTarget.FromPath(@"%SystemRoot%\app.exe") is null &&
    StartupTarget.FromPath(@"C:app.exe") is null, "No relative or environment-based resolution");
Check(StartupTarget.FromPath(@"\\server\share\app.exe") is null &&
    StartupTarget.FromPath(@"\\?\C:\app.exe") is null &&
    StartupTarget.FromPath(@"C:\folder\file.exe:stream.exe") is null, "Network, device and alternate streams rejected");
Check(StartupTarget.FromPath(@"C:\folder\..\app.exe") is null &&
    StartupTarget.FromPath(@"C:\CON.exe") is null &&
    StartupTarget.FromPath(@"C:\folder\x.lnk") is null, "Traversal, device names and shortcuts rejected");
Check(StartupTarget.FromCommand("\"C:\\app.exe") is null &&
    StartupTarget.FromCommand("\"C:\\app.exe\"bad") is null, "Malformed quotes rejected");
Check(StartupTarget.FromCommand(new string('a', 4097)) is null, "Oversized command not parsed");

var payload = new StartupProviderPayload
{
    SchemaVersion = 1,
    Tasks = new() { Available = true, Rows = new[] {
        new StartupProviderRow { Name = "Example task", State = "Ready", Location = "\\Example\\",
            RawTarget = @"C:\Program Files\Example\app.exe", Context = "One action" } } },
    Services = new() { Available = true, Rows = new[] {
        new StartupProviderRow { Name = "Example service", State = "Stopped",
            RawTarget = """ "C:\Example\app.exe" --fixture-private-value """, Context = "Start mode: Manual" } } }
};
var parsed = WindowsStartupReader.ParseProviderPayload(JsonSerializer.Serialize(payload));
Check(parsed.Count == 2 && parsed.All(s => s.Available), "Task and service provider separation");
Check(parsed[0].Rows[0].Target == @"C:\Program Files\Example\app.exe" &&
    parsed[1].Rows[0].Target == @"C:\Example\app.exe", "Direct task field and service command parsed separately");
Check(!JsonSerializer.Serialize(parsed).Contains("fixture-private-value"), "Command arguments omitted from inventory");

var empty = payload with { Tasks = new() { Available = true }, Services = new() { Available = false, Note = "Unavailable" } };
var emptyParsed = WindowsStartupReader.ParseProviderPayload(JsonSerializer.Serialize(empty));
Check(emptyParsed[0].Available && emptyParsed[0].Rows.Count == 0 && !emptyParsed[1].Available,
    "Successful empty source distinguished from unavailable");
var reversePartial = WindowsStartupReader.ParseProviderPayload(JsonSerializer.Serialize(payload with
{
    Tasks = new() { Available = false, Note = "Timeout" }
}));
Check(!reversePartial[0].Available && reversePartial[1].Available && reversePartial[1].Rows.Count == 1,
    "An unavailable task provider does not suppress available service rows");
var repeats = payload with { Tasks = new() { Available = true, Rows = Enumerable.Repeat(payload.Tasks.Rows[0], 505).ToArray() } };
var capped = WindowsStartupReader.ParseProviderPayload(JsonSerializer.Serialize(repeats));
Check(capped[0].Rows.Count == WindowsStartupReader.RowLimit && capped[0].Truncated, "Retained row cap");
var unnamed = payload with { Tasks = new() { Available = true, Rows = new[] { new StartupProviderRow() } } };
var skipped = WindowsStartupReader.ParseProviderPayload(JsonSerializer.Serialize(unnamed));
Check(skipped[0].Rows.Count == 0 && skipped[0].Skipped == 1, "Malformed row explicitly skipped");
try
{
    WindowsStartupReader.ParseProviderPayload("""{"SchemaVersion":1,"Tasks":{"Available":true},"Services":{"Available":false,"Rows":[]}}""");
    throw new Exception("FAIL: missing rows accepted");
}
catch (JsonException) { Console.WriteLine("PASS: Missing rows rejected"); }
try
{
    WindowsStartupReader.ParseProviderPayload(JsonSerializer.Serialize(payload with { SchemaVersion = 99 }));
    throw new Exception("FAIL: wrong schema accepted");
}
catch (JsonException) { Console.WriteLine("PASS: Unexpected schema rejected"); }

var nativeTasks = WindowsNativeStartupReader.ParseTaskCsv(
    "\"\\Example\\Task, with comma\",\"N/A\",\"Ready\"\n" +
    "\"\\Task \"\"with quotes\"\"\",\"N/A\",\"Disabled\"");

Check(nativeTasks.Available && nativeTasks.Rows.Count == 2, "Native task CSV rows including quoted names");
Check(nativeTasks.Rows.All(r => r.Target is null && !r.CanInspect), "Basic task inventory does not invent executable targets");
Check(nativeTasks.Rows[0].Name == "Task, with comma" && nativeTasks.Rows[1].Name == "Task \"with quotes\"", "CSV comma and escaped quote parsing");
Check(!WindowsNativeStartupReader.ParseTaskCsv("Unrecognized diagnostic message").Available, "Unrecognized task output is unavailable");
var taskRows = string.Join(Environment.NewLine, Enumerable.Repeat(""" "\Task","N/A","Ready" """.Trim(), 505));
var nativeCap = WindowsNativeStartupReader.ParseTaskCsv(taskRows);
Check(nativeCap.Available && nativeCap.Truncated && nativeCap.Rows.Count == WindowsStartupReader.RowLimit, "Native task row cap");
Check(WindowsNativeStartupReader.ParseTaskCsv("").Available, "Empty native task output distinct from failed output");

using (var cancelled = new CancellationTokenSource())
{
    cancelled.Cancel();
    try
    {
        await new WindowsStartupReader().ReadAsync(cancelled.Token);
        throw new Exception("FAIL: pre-cancel not observed");
    }
    catch (OperationCanceledException) { Console.WriteLine("PASS: Pre-cancelled snapshot"); }
}
var syntheticEntry = new StartupEntry("Registry", "Unresolved", "Fixture", "Present", null, "Synthetic");
var rejected = await new WindowsStartupReader().InspectAsync(syntheticEntry);
Check(rejected.Sha256 is null && rejected.Signature is null, "No file inspection for unresolved target");
Console.WriteLine("Synthetic startup intelligence smoke checks passed.");

if (args.Contains("--live"))
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Run live checks on Windows.");
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(150));
    Console.WriteLine("Reading native task and service providers; allow up to 90 seconds for both queries.");
    var reader = new WindowsStartupReader();
    var snapshot = await reader.ReadAsync(deadline.Token);
    Check(snapshot.Sources.Count == (Environment.Is64BitOperatingSystem ? 10 : 8), "Expected source coverage layout");
    Check(snapshot.Sources.All(s => s.Rows.Count <= WindowsStartupReader.RowLimit && s.Skipped >= 0), "Live retained-row bounds");
    Check(snapshot.Sources.All(s => s.Available || s.Rows.Count == 0), "Unavailable sources contain no fabricated entries");
    Check(snapshot.Entries.All(e => e.Target is null || StartupTarget.FromPath(e.Target) == e.Target),
        "Live candidate paths obey strict syntax");

    bool complete = snapshot.Sources.All(s => s.Available);
    foreach (var s in snapshot.Sources)
        Console.WriteLine($"{s.Name}: available={s.Available}; rows={s.Rows.Count}; limited={s.Truncated}; skipped={s.Skipped}"
            + (s.Note is null ? "" : $"; {s.Note}"));

    // Inspect the running test host on disk, not an arbitrary startup entry.
    string? candidate = StartupTarget.FromPath(Environment.ProcessPath);
    bool fileChecked = false;
    if (candidate is not null)
    {
        var own = new StartupEntry("Test", "Current test host", "Known local host", "Running", candidate, "Smoke check");
        var reading = await reader.InspectAsync(own, deadline.Token);
        if (reading.Sha256 is not null && reading.Bytes is >= 0 and <= WindowsStartupReader.MaxInspectableBytes)
        {
            using var stream = File.OpenRead(candidate);
            Check(Convert.ToHexString(SHA256.HashData(stream)) == reading.Sha256, "Live executable fingerprint matches independent SHA-256");
            Check(reading.Signature is not null && !string.IsNullOrWhiteSpace(reading.Signature.Status),
                "Live signature status explicitly reported");
            fileChecked = true;
            Console.WriteLine("Signature status: " + reading.Signature!.Status);
        }
        else Console.WriteLine("Host inspection unavailable: " + reading.Note);
    }

    if (!complete || !fileChecked)
    {
        Console.WriteLine("Live integration is partial/unavailable; review the source status and file result.");
        return 2;
    }
    Console.WriteLine("All startup source queries returned available results; live file inspection checks passed.");
}
return 0;
