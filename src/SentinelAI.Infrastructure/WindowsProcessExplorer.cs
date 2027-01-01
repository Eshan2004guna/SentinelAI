using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>Read-only process snapshots and user-selected on-disk executable inspection.</summary>
public sealed class WindowsProcessExplorer
{
    public const int MaxRows = 1000;
    public const long MaxInspectableBytes = 64L * 1024 * 1024;
    private const FileAttributes ExcludedFlags = FileAttributes.ReparsePoint | FileAttributes.Offline |
        FileAttributes.Device | (FileAttributes)0x00440000;

    private Dictionary<int, PreviousSample> _previous = new();

    // Capture must be called serially by its owner.
    public ProcessExplorerSnapshot Capture(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        cancellationToken.ThrowIfCancellationRequested();
        var processes = Process.GetProcesses();
        var entries = new List<ProcessExplorerEntry>();
        var next = new Dictionary<int, PreviousSample>();
        try
        {
            foreach (var process in processes.Take(MaxRows))
            {
                cancellationToken.ThrowIfCancellationRequested();
                int pid;
                try { pid = process.Id; }
                catch (Exception ex) when (Expected(ex)) { continue; }
                string name = $"PID {pid}";
                try { name = process.ProcessName; }
                catch (Exception ex) when (Expected(ex)) { }
                long? memory = null;
                try { memory = process.WorkingSet64; }
                catch (Exception ex) when (Expected(ex)) { }
                long? start = null;
                double? cpu = null;
                try { start = process.StartTime.ToUniversalTime().Ticks; }
                catch (Exception ex) when (Expected(ex)) { }
                if (start.HasValue)
                {
                    try
                    {
                        var sample = new PreviousSample(start.Value, process.TotalProcessorTime.TotalSeconds, Stopwatch.GetTimestamp());
                        if (_previous.TryGetValue(pid, out var previous) && previous.StartUtcTicks == sample.StartUtcTicks &&
                            sample.CpuSeconds >= previous.CpuSeconds)
                        {
                            double seconds = Stopwatch.GetElapsedTime(previous.Timestamp, sample.Timestamp).TotalSeconds;
                            if (seconds >= 0.25)
                                cpu = Math.Clamp(100 * (sample.CpuSeconds - previous.CpuSeconds) /
                                    seconds / Math.Max(1, Environment.ProcessorCount), 0.0, 100.0);
                        }
                        next[pid] = sample;
                    }
                    catch (Exception ex) when (Expected(ex)) { }
                }
                entries.Add(new ProcessExplorerEntry(pid, name, start, cpu, memory));
            }
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }
        _previous = next;
        return new ProcessExplorerSnapshot(DateTimeOffset.Now, processes.Length, processes.Length > MaxRows,
            entries.OrderByDescending(p => p.CpuPercent ?? -1).ThenByDescending(p => p.WorkingSetBytes ?? -1).ToArray());
    }

    public async Task<ProcessInspectionResult> InspectAsync(ProcessExplorerEntry selected,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(selected);
        cancellationToken.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows() || !selected.StartUtcTicks.HasValue)
            return Unavailable(selected, "A verified process start identity is unavailable. Refresh the list and select another process.");
        string? path = null;
        long? length = null;
        try
        {
            using var process = Process.GetProcessById(selected.ProcessId);
            if (process.StartTime.ToUniversalTime().Ticks != selected.StartUtcTicks.Value || process.HasExited)
                return Unavailable(selected, "Process identity changed or exited. Refresh the list.");
            path = process.MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(path))
                return Unavailable(selected, "Main executable path is unavailable.");
            path = Path.GetFullPath(path);
            if (!IsEligibleLocalFile(path))
                return Unavailable(selected, "Path is not an eligible local ordinary file (remote, reparse, offline or special entry).", path);

            var info = new FileInfo(path);
            length = info.Length;
            var lastWrite = info.LastWriteTimeUtc;
            if (length < 0 || length > MaxInspectableBytes)
                return Unavailable(selected, "File exceeds the 64 MiB inspection budget. Hash and signature were not queried.", path, length);

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[65536];
            long total = 0;
            while (total < length.Value)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length.Value - total)),
                    cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    return Unavailable(selected, "Executable file changed or became unreadable during hashing.", path, length);
                hasher.AppendData(buffer, 0, read);
                total += read;
            }
            string hash = Convert.ToHexString(hasher.GetHashAndReset());
            info.Refresh();
            if (!info.Exists || info.Length != length || info.LastWriteTimeUtc != lastWrite || stream.Length != length)
                return Unavailable(selected, "Executable metadata changed during hashing; observation discarded.", path, length);

            // Check the path again before invoking the built-in signature reader.
            if (!IsEligibleLocalFile(path))
                return Unavailable(selected, "Executable path attributes changed; observation discarded.", path, length);

            var signature = await new WindowsAuthenticodeReader().ReadAsync(path, cancellationToken).ConfigureAwait(false);
            info.Refresh();
            if (!info.Exists || info.Length != length || info.LastWriteTimeUtc != lastWrite || stream.Length != length)
                return Unavailable(selected, "Executable metadata changed during signature checking; observation discarded.", path, length);

            return new ProcessInspectionResult(selected.ProcessId, selected.Name, path, length, hash, signature,
                "Read-only observation of the on-disk executable identified at inspection start; not verification of the running memory image. Signature validity or absence alone is not a malware verdict.");
        }
        catch (Exception ex) when (Expected(ex))
        {
            return Unavailable(selected, $"Selected process or executable could not be read ({ex.GetType().Name}).", path, length);
        }
    }

    private static bool IsEligibleLocalFile(string path)
    {
        string? root = Path.GetPathRoot(path);
        if (root is null || root.Length != 3 || root[1] != ':' || root[2] != '\\') return false;
        if (new DriveInfo(root).DriveType is not (DriveType.Fixed or DriveType.Removable)) return false;
        if ((File.GetAttributes(path) & (ExcludedFlags | FileAttributes.Directory)) != 0) return false;
        string? parent = Path.GetDirectoryName(path);
        while (parent is not null)
        {
            if ((File.GetAttributes(parent) & ExcludedFlags) != 0) return false;
            parent = Path.GetDirectoryName(parent);
        }
        return true;
    }

    private static ProcessInspectionResult Unavailable(ProcessExplorerEntry selected, string note, string? path = null, long? length = null)
        => new(selected.ProcessId, selected.Name, path, length, null, null, note);

    private static bool Expected(Exception ex) => ex is Win32Exception or InvalidOperationException or
        UnauthorizedAccessException or NotSupportedException or IOException or ArgumentException or System.Security.SecurityException;

    private readonly record struct PreviousSample(long StartUtcTicks, double CpuSeconds, long Timestamp);
}
