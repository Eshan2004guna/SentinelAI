using SentinelAI.Core;
using SentinelAI.Infrastructure;

static void Check(bool condition, string description)
{
    if (!condition) throw new InvalidOperationException("FAIL: " + description);
    Console.WriteLine("PASS: " + description);
}

static bool InRange(double? value) => value.HasValue && value.Value >= 0 && value.Value <= 100;

var monitor = new WindowsSystemMonitor();
var first = monitor.Capture(resetBaselines: true);
Check(first.CpuPercent is null, "First CPU sample does not report fabricated usage");
Check(first.MemoryTotalBytes is > 0 && first.MemoryAvailableBytes.HasValue &&
      first.MemoryAvailableBytes.Value <= first.MemoryTotalBytes.Value, "Physical RAM measurement");
Check(first.DiskTotalBytes is > 0 && first.DiskFreeBytes is >= 0 &&
      first.DiskFreeBytes.Value <= first.DiskTotalBytes.Value, "System drive measurement");
Check(first.ProcessCount is > 0 && first.Processes.Count is > 0 and <= 40, "Local process enumeration and row limit");
Check(first.Processes.All(p => p.CpuPercent is null), "First process sample has no invented CPU values");
Check(first.Uptime >= TimeSpan.Zero, "Nonnegative uptime");
Thread.Sleep(1600);
var second = monitor.Capture();
Check(InRange(second.CpuPercent), "CPU utilization after two measurements is in 0–100%");
Check(InRange(second.MemoryUsedPercent), "Memory percentage range");
Check(InRange(second.DiskUsedPercent), "Disk percentage range");
Check(second.Processes.All(p => p.CpuPercent is null || InRange(p.CpuPercent)),
      "Every available process CPU value is in range");
Check(second.Processes.Any(p => p.CpuPercent.HasValue), "At least one process CPU delta is available");
Check(second.CapturedAt >= first.CapturedAt, "Sample timestamp progression");
var reset = monitor.Capture(resetBaselines: true);
Check(reset.CpuPercent is null && reset.Processes.All(p => p.CpuPercent is null),
      "Resume resets measurement baselines");
Console.WriteLine("All Windows monitoring smoke checks passed.");
