using SentinelAI.Core;
using SentinelAI.Infrastructure;

static void Check(bool condition, string description)
{
    if (!condition) throw new InvalidOperationException("FAIL: " + description);
    Console.WriteLine("PASS: " + description);
}

// Synthetic JSON fixture only: these invented records are never displayed by the desktop app.
const string fixture = """
    {"SchemaVersion":1,"StatusRead":true,"ThreatsRead":true,"DetectionsRead":true,
      "Status":{"AntivirusEnabled":true,"RealTimeProtectionEnabled":false,"AntivirusSignatureVersion":"fixture-version"},
      "Threats":[{"ThreatId":"100","Name":"Fixture record","SeverityCode":"5","IsActive":true,"Resources":["fixture resource"]}],
      "Detections":[{"ThreatId":"100","StatusCode":"3","ActionSuccess":true,"InitialDetectionTime":"2025-01-01T00:00:00Z","Resources":[]}]}
    """;
var parsed = WindowsDefenderReader.ParsePayload(fixture);
Check(parsed.StatusRead && parsed.Status?.AntivirusEnabled == true, "Provider antivirus field preserved");
Check(parsed.Status?.RealTimeProtectionEnabled == false, "Explicit false is preserved");
Check(parsed.Status?.BehaviorMonitorEnabled is null, "Missing boolean is unknown, not false");
Check(parsed.ThreatsRead && parsed.Threats.Length == 1 && parsed.Threats[0].SeverityCode == "5", "Threat row and raw severity code preserved");
Check(parsed.DetectionsRead && parsed.Detections.Single().ActionSuccess == true, "Detection row and action result preserved");
Check(parsed.Detections[0].ThreatId == parsed.Threats[0].ThreatId, "Threat IDs link records");

var empty = WindowsDefenderReader.ParsePayload("""{"SchemaVersion":1,"StatusRead":false,"ThreatsRead":true,"DetectionsRead":true,"Threats":[],"Detections":[]}""");
Check(empty.ThreatsRead && empty.Threats.Length == 0, "Successful empty response is distinguished from unavailable");
var failure = WindowsDefenderReader.ParsePayload("""{"SchemaVersion":1,"StatusRead":false,"ThreatsRead":false,"DetectionsRead":false,"StatusError":"fixture access denied"}""");
Check(!failure.StatusRead && failure.Status is null && !failure.ThreatsRead && failure.Threats.Length == 0, "Access failure never becomes a clean verdict");
Check(failure.StatusError == "fixture access denied", "Provider error retained");
try
{
    WindowsDefenderReader.ParsePayload("""{"SchemaVersion":9}""");
    throw new InvalidOperationException("FAIL: Unknown schema accepted");
}
catch (InvalidDataException) { Console.WriteLine("PASS: Unknown schema rejected"); }

var many = string.Join(",", Enumerable.Repeat("""{"ThreatId":"1","Name":"fixture"}""", 101));
var capped = WindowsDefenderReader.ParsePayload("{\"SchemaVersion\":1,\"ThreatsRead\":true,\"Threats\":[" + many + "]}");
Check(capped.Threats.Length == 100 && capped.ThreatsTruncated, "Result bound does not imply full history");
Console.WriteLine("All Defender fixture tests passed.");

if (args.Contains("--live", StringComparer.Ordinal))
{
    Console.WriteLine("Reading the local Defender provider (no actions or changes)...");
    var live = await new WindowsDefenderReader().ReadAsync();
    Check(live.SchemaVersion == 1, "Live query returned expected response type");
    Check(live.StatusRead ? live.Status is not null : !string.IsNullOrWhiteSpace(live.StatusError), "Live status has data or a reported failure");
    Check(live.Threats.Length <= 100 && live.Detections.Length <= 100, "Live result bounds");
    Console.WriteLine($"Live provider availability: status={live.StatusRead}, threats={live.ThreatsRead}, detections={live.DetectionsRead}");
    if (live.StatusRead) Console.WriteLine($"Antivirus enabled: {live.Status!.AntivirusEnabled?.ToString() ?? "Unknown"}; real-time protection: {live.Status.RealTimeProtectionEnabled?.ToString() ?? "Unknown"}");
    else Console.WriteLine("Status unavailable: " + live.StatusError);
    Console.WriteLine($"Threat rows={live.Threats.Length}; detection rows={live.Detections.Length} (not a clean-system verdict)");
}
