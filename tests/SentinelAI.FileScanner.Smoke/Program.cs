using System.Security.Cryptography;
using SentinelAI.Core;
using SentinelAI.Security;

static void Check(bool condition, string description)
{
    if (!condition) throw new InvalidOperationException("FAIL: " + description);
    Console.WriteLine("PASS: " + description);
}

string temp = Path.Combine(Path.GetTempPath(), "SentinelAI-fixtures-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(temp);
try
{
    byte[] data = new byte[] { 1, 2, 3, 4, 5 };
    string normal = Path.Combine(temp, "document.txt");
    File.WriteAllBytes(normal, data);
    string doubleExtension = Path.Combine(temp, "invoice.pdf.exe");
    File.WriteAllText(doubleExtension, "Harmless fixture; not an executable.");
    string prefix = Path.Combine(temp, "prefix.txt");
    File.WriteAllBytes(prefix, new byte[] { (byte)'M', (byte)'Z', 0, 0 });
    string large = Path.Combine(temp, "large.bin");
    File.WriteAllBytes(large, new byte[1024]);
    var scanner = new FileInventoryScanner();
    var limits = new ScanLimits(100, 100, 128, 4096);
    var report = scanner.Scan(new[] { temp }, FileScanMode.Custom, limits);
    Check(report.Outcome == FileScanOutcome.Completed, "Fixture inventory completed");
    Check(report.Progress.FilesHashed == 3 && report.Progress.SkippedEntries == 1, "Oversize entry skipped; three normal files hashed");
    var normalEntry = report.Results.Single(o => o.Path == normal);
    Check(normalEntry.Sha256 == Convert.ToHexString(SHA256.HashData(data)), "Exact SHA-256 fingerprint");
    Check(normalEntry.Indicators.Count == 0, "Ordinary fixture has no configured indicator");
    Check(report.Results.Single(o => o.Path == doubleExtension).Indicators.Any(i => i.Contains("double extension")), "Double-extension indicator");
    Check(report.Results.Single(o => o.Path == prefix).Indicators.Any(i => i.Contains("MZ byte prefix")), "Unexpected prefix indicator");
    Check(report.Progress.FilesWithIndicators == 2, "Indicator count");
    Check(report.Results.Count <= FileInventoryScanner.MaxVisibleResults, "Bounded retained observations");
    Check(File.ReadAllBytes(normal).SequenceEqual(data) && File.Exists(doubleExtension) && File.Exists(large), "Input files unchanged");
    var limited = scanner.Scan(new[] { temp }, FileScanMode.Custom, new ScanLimits(1,100,4096,4096));
    Check(limited.Outcome == FileScanOutcome.Limited && limited.Progress.FilesExamined == 1, "File count budget enforced");
    var byteLimited = scanner.Scan(new[] { normal }, FileScanMode.Custom, new ScanLimits(10,10,128,4));
    Check(byteLimited.Progress.BytesRead == 0 && byteLimited.Progress.SkippedEntries == 1, "Byte budget prevents too-large file read");
    using var cts = new CancellationTokenSource();
    cts.Cancel();
    var cancelled = scanner.Scan(new[] { temp }, FileScanMode.Custom, limits, cancellationToken: cts.Token);
    Check(cancelled.Outcome == FileScanOutcome.Cancelled && cancelled.Progress.FilesHashed == 0, "Pre-cancelled scan is safe");
    Console.WriteLine("All file inventory smoke checks passed.");
}
finally
{
    Directory.Delete(temp, recursive: true);
}
