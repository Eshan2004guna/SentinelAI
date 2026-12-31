using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>
/// Local, read-only sampling. Call Capture serially; no file contents,
/// executable paths, command lines or network destinations are collected.
/// </summary>
public sealed class WindowsSystemMonitor
{
    private const int MaxDisplayedProcesses = 40;
    private CpuTimes? _previousSystemCpu;
    private Dictionary<int, ProcessSample> _previousProcesses = new();

    public MonitoringSnapshot Capture(bool resetBaselines = false, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows monitoring requires Windows.");

        cancellationToken.ThrowIfCancellationRequested();
        if (resetBaselines)
        {
            _previousSystemCpu = null;
            _previousProcesses.Clear();
        }

        double? cpu = ReadCpu();
        var (memoryTotal, memoryAvailable) = ReadMemory();
        var (drive, diskTotal, diskFree) = ReadDisk();
        var (processCount, processes) = ReadProcesses(cancellationToken);

        return new MonitoringSnapshot(DateTimeOffset.Now, cpu, memoryTotal, memoryAvailable,
            drive, diskTotal, diskFree, TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64)),
            processCount, processes);
    }

    private double? ReadCpu()
    {
        if (!GetSystemTimes(out var idle, out var kernel, out var user))
        {
            _previousSystemCpu = null;
            return null;
        }

        var current = new CpuTimes(idle.Value, kernel.Value, user.Value);
        var previous = _previousSystemCpu;
        _previousSystemCpu = current;

        if (previous is null || current.Idle < previous.Value.Idle ||
            current.Kernel < previous.Value.Kernel || current.User < previous.Value.User)
            return null;

        double totalDelta = (double)(current.Kernel - previous.Value.Kernel) +
            (double)(current.User - previous.Value.User);
        double idleDelta = current.Idle - previous.Value.Idle;

        // Kernel time includes idle time; subtract idle exactly once.
        return totalDelta > 0 ? Math.Clamp(100.0 * (totalDelta - idleDelta) / totalDelta, 0.0, 100.0) : null;
    }

    private static (ulong? Total, ulong? Available) ReadMemory()
    {
        var status = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        return GlobalMemoryStatusEx(ref status)
            ? (status.TotalPhys, status.AvailPhys)
            : (null, null);
    }

    private static (string? Drive, long? Total, long? Free) ReadDisk()
    {
        try
        {
            string? root = Path.GetPathRoot(Environment.SystemDirectory);
            if (string.IsNullOrEmpty(root)) return (null, null, null);
            var drive = new DriveInfo(root);
            return (drive.Name, drive.TotalSize, drive.TotalFreeSpace);
        }
        catch (Exception ex) when (IsExpectedAccessFailure(ex))
        {
            return (null, null, null);
        }
    }

    private (int? Count, IReadOnlyList<ProcessReading> Readings) ReadProcesses(CancellationToken cancellationToken)
    {
        Process[] processes;
        try { processes = Process.GetProcesses(); }
        catch (Exception ex) when (IsExpectedAccessFailure(ex))
        {
            _previousProcesses.Clear();
            return (null, Array.Empty<ProcessReading>());
        }

        var next = new Dictionary<int, ProcessSample>(processes.Length);
        var readings = new List<ProcessReading>(processes.Length);
        try
        {
            foreach (var process in processes)
            {
                cancellationToken.ThrowIfCancellationRequested();

                int pid;
                try { pid = process.Id; }
                catch (Exception ex) when (IsExpectedAccessFailure(ex)) { continue; }

                string name = $"PID {pid}";
                try { name = process.ProcessName; }
                catch (Exception ex) when (IsExpectedAccessFailure(ex)) { }

                long? workingSet = null;
                try { workingSet = process.WorkingSet64; }
                catch (Exception ex) when (IsExpectedAccessFailure(ex)) { }

                double? cpu = null;
                try
                {
                    long started = process.StartTime.ToUniversalTime().Ticks;
                    double cpuSeconds = process.TotalProcessorTime.TotalSeconds;
                    long observedAt = Stopwatch.GetTimestamp();
                    var current = new ProcessSample(started, cpuSeconds, observedAt);

                    if (_previousProcesses.TryGetValue(pid, out var previous) &&
                        previous.Started == started && current.CpuSeconds >= previous.CpuSeconds)
                    {
                        double elapsed = Stopwatch.GetElapsedTime(previous.ObservedAt, observedAt).TotalSeconds;
                        // Estimated share across logical processors available to this application.
                        if (elapsed >= 0.25)
                            cpu = Math.Clamp(100.0 * (current.CpuSeconds - previous.CpuSeconds) /
                                elapsed / Math.Max(1, Environment.ProcessorCount), 0.0, 100.0);
                    }
                    next[pid] = current;
                }
                catch (Exception ex) when (IsExpectedAccessFailure(ex)) { }

                readings.Add(new ProcessReading(pid, name, cpu, workingSet));
            }
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }

        _previousProcesses = next;
        return (processes.Length, readings
            .OrderByDescending(p => p.CpuPercent ?? -1)
            .ThenByDescending(p => p.WorkingSetBytes ?? -1)
            .Take(MaxDisplayedProcesses)
            .ToArray());
    }

    private static bool IsExpectedAccessFailure(Exception ex) =>
        ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException or
            NotSupportedException or IOException or ArgumentException or System.Security.SecurityException;

    private readonly record struct CpuTimes(ulong Idle, ulong Kernel, ulong User);
    private readonly record struct ProcessSample(long Started, double CpuSeconds, long ObservedAt);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileTime
    {
        public uint Low;
        public uint High;
        public readonly ulong Value => ((ulong)High << 32) | Low;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatus
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(out NativeFileTime idleTime, out NativeFileTime kernelTime, out NativeFileTime userTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus buffer);
}
