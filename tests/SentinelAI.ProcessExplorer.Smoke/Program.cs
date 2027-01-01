using System.Diagnostics;
using SentinelAI.Core;
using SentinelAI.Infrastructure;

static void Check(bool condition, string description)
{
    if (!condition) throw new InvalidOperationException("FAIL: " + description);
    Console.WriteLine("PASS: " + description);
}

Check(!new ProcessExplorerEntry(1,"fixture",null,null,null).HasResourceNotice, "Missing metrics do not create resource notices");
Check(new ProcessExplorerEntry(1,"fixture",1,25,null).HasResourceNotice, "CPU resource threshold");
Check(new ProcessExplorerEntry(1,"fixture",1,null,536870912).HasResourceNotice, "Memory resource threshold");
var explorer = new WindowsProcessExplorer();
var first = explorer.Capture();
Check(first.EnumeratedCount > 0 && first.Entries.Count is > 0 and <= WindowsProcessExplorer.MaxRows, "Bounded local process enumeration");
Check(first.Entries.All(p => p.CpuPercent is null), "Initial CPU values are not fabricated");
await Task.Delay(1200);
var second = explorer.Capture();
Check(second.Entries.Any(p => p.CpuPercent.HasValue), "At least one measured CPU delta");
Check(second.Entries.All(p => p.CpuPercent is null || p.CpuPercent is >= 0 and <= 100), "CPU range check");
using var self = Process.GetCurrentProcess();
var own = new ProcessExplorerEntry(self.Id, self.ProcessName, self.StartTime.ToUniversalTime().Ticks, null, null);
var stale = await explorer.InspectAsync(own with {StartUtcTicks = own.StartUtcTicks!.Value + 1});
Check(stale.ExecutablePath is null && stale.Sha256 is null, "Mismatched process identity rejected");
var unknown = await explorer.InspectAsync(own with {StartUtcTicks = null});
Check(unknown.ExecutablePath is null, "Unknown process identity rejected");
var current = await explorer.InspectAsync(own);
Check(!string.IsNullOrWhiteSpace(current.ExecutablePath), "Own process executable path");
if (current.FileSizeBytes is > 0 and <= WindowsProcessExplorer.MaxInspectableBytes)
{
    Check(current.Sha256?.Length == 64, "SHA-256 computed for own executable");
    Check(!string.IsNullOrWhiteSpace(current.Signature?.Status), "Signature provider state returned, including explicit unavailable");
}
else Console.WriteLine("INFO: Own executable size/access was outside test inspection limits.");
using var token = new CancellationTokenSource();
token.Cancel();
try
{
    explorer.Capture(token.Token);
    throw new InvalidOperationException("FAIL: Cancellation not honored");
}
catch (OperationCanceledException) { Console.WriteLine("PASS: Pre-cancelled capture"); }
Console.WriteLine("Process explorer smoke checks passed.");
