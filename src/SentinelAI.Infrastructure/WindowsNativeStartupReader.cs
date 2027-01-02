using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>Local read-only native inventory. Does not launch, modify or delete tasks/services.</summary>
public static class WindowsNativeStartupReader
{
    private const int ServiceBufferBytes = 256 * 1024;
    private const int ConfigBufferBytes = 8 * 1024;
    private const int TaskOutputLimit = 2_000_000;
    private const int TimeoutSeconds = 45;
    private static int _serviceWorkerActive;

    public static async Task<IReadOnlyList<StartupSource>> ReadAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        // The native queries are independent and run sequentially to limit resource use.
        var tasks = await ReadTasksAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        var services = await ReadServicesAsync(token).ConfigureAwait(false);
        return new[] { tasks, services };
    }

    private static StartupSource TaskFailure(string note) =>
        new("Task Scheduler", "Scheduled task", false, false, 0, Array.Empty<StartupEntry>(), note);
    private static StartupSource ServiceFailure(string note) =>
        new("Windows services", "Service", false, false, 0, Array.Empty<StartupEntry>(), note);

    private static async Task<StartupSource> ReadTasksAsync(CancellationToken token)
    {
        // System tool, fixed local query, no task execution, arguments or remote hosts.
        string tool = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
        if (!File.Exists(tool)) return TaskFailure("System task-query utility unavailable.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(TimeoutSeconds));
        var clock = Stopwatch.StartNew();
        Encoding encoding;
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            encoding = Encoding.GetEncoding((int)GetOEMCP());
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            encoding = Encoding.UTF8;
        }
        using var reader = new Process
        {
            StartInfo = new ProcessStartInfo(tool)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = encoding,
                StandardErrorEncoding = encoding
            }
        };
        foreach (string arg in new[] { "/Query", "/FO", "CSV", "/NH" })
            reader.StartInfo.ArgumentList.Add(arg);
        bool started = false;
        try
        {
            token.ThrowIfCancellationRequested();
            started = reader.Start();
            if (!started) return TaskFailure("Task query could not start.");
            var output = ReadBoundedAsync(reader.StandardOutput, TaskOutputLimit, deadline.Token);
            var error = ReadBoundedAsync(reader.StandardError, 4096, deadline.Token);
            await Task.WhenAll(output, error, reader.WaitForExitAsync(deadline.Token))
                .WaitAsync(deadline.Token).ConfigureAwait(false);
            var (csv, truncated) = await output.ConfigureAwait(false);
            if (reader.ExitCode != 0)
                return TaskFailure($"Native task query returned exit code {reader.ExitCode}; no rows inferred.");
            if (truncated) return TaskFailure("Task query output exceeded its bounded buffer.");
            var source = ParseTaskCsv(csv);
            return source with { Note = $"Native query: {clock.Elapsed.TotalSeconds:F1}s; " + source.Note };
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return TaskFailure("Native task query timed out after 45s."); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or
            InvalidOperationException or NotSupportedException or UnauthorizedAccessException)
        {
            return TaskFailure($"Native task query unavailable ({ex.GetType().Name}).");
        }
        finally
        {
            if (started)
            {
                try { if (!reader.HasExited) reader.Kill(); }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException) { }
            }
        }
    }

    // Nonverbose, headerless CSV: task path, next-run display, status display.
    // Keep locale-specific status as text; never infer a malicious or safe verdict.
    public static StartupSource ParseTaskCsv(string csv)
    {
        var rows = new List<StartupEntry>();
        int skipped = 0;
        bool truncated = false;
        using var lines = new StringReader(csv.TrimStart('\uFEFF'));
        string? line;
        while ((line = lines.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (!TryParseCsv(line, out var fields) || fields.Count != 3 ||
                !fields[0].StartsWith('\\') || fields[0].EndsWith('\\') ||
                fields[0].Any(char.IsControl))
            {
                skipped++;
                continue;
            }
            if (rows.Count >= WindowsStartupReader.RowLimit) { truncated = true; break; }
            string taskPath = fields[0];
            int split = taskPath.LastIndexOf('\\');
            rows.Add(new("Scheduled task", Clip(taskPath[(split + 1)..]), Clip(taskPath[..(split + 1)]),
                Clip(fields[2]), null,
                "Next-run display: " + Clip(fields[1]) + "; basic inventory only. Task executable and arguments not queried."));
        }
        if (rows.Count == 0 && skipped > 0)
            return TaskFailure("Native task output did not contain recognizable rows.");
        string note = "Basic task inventory; executable metadata not queried."
            + (truncated ? " Row limit reached." : "")
            + (skipped > 0 ? $" {skipped} unrecognized rows skipped." : "");
        return new("Task Scheduler", "Scheduled task", true, truncated, skipped, rows, note);
    }

    private static bool TryParseCsv(string line, out List<string> fields)
    {
        fields = new List<string>();
        int i = 0;
        while (true)
        {
            var value = new StringBuilder();
            if (i < line.Length && line[i] == '"')
            {
                i++;
                bool closed = false;
                while (i < line.Length)
                {
                    char c = line[i++];
                    if (c != '"') { value.Append(c); continue; }
                    if (i < line.Length && line[i] == '"') { value.Append('"'); i++; continue; }
                    closed = true;
                    break;
                }
                if (!closed || (i < line.Length && line[i] != ',')) return false;
            }
            else
            {
                while (i < line.Length && line[i] != ',')
                {
                    if (line[i] == '"') return false;
                    value.Append(line[i++]);
                }
            }
            fields.Add(value.ToString());
            if (fields.Count > 3) return false;
            if (i == line.Length) return true;
            i++; // comma; a trailing comma represents an empty field
        }
    }

    private static async Task<StartupSource> ReadServicesAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        // A blocked synchronous OS/RPC call cannot be forcibly interrupted safely.
        // Allow at most one such worker; abandon the wait at the deadline and let it
        // release native handles when the call returns. Do not spawn more blocked workers.
        if (Interlocked.CompareExchange(ref _serviceWorkerActive, 1, 0) != 0)
            return ServiceFailure("A previous native service query is still finishing. Try again later.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(TimeoutSeconds));
        CancellationToken workerToken = deadline.Token;
        var worker = Task.Run(() =>
        {
            try { return ReadServicesNative(workerToken); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or
                NotSupportedException or UnauthorizedAccessException or ExternalException)
            {
                return ServiceFailure($"Native service query unavailable ({ex.GetType().Name}).");
            }
            finally { Interlocked.Exchange(ref _serviceWorkerActive, 0); }
        });
        // Observe an exception even when the caller has stopped waiting.
        _ = worker.ContinueWith(t => { _ = t.Exception; }, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        try { return await worker.WaitAsync(workerToken).ConfigureAwait(false); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            return ServiceFailure("Native service query timed out after 45s; no stale rows retained.");
        }
    }

    private static StartupSource ReadServicesNative(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var clock = Stopwatch.StartNew();
        // SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE only.
        IntPtr manager = OpenSCManagerW(null, null, 0x0001 | 0x0004);
        if (manager == IntPtr.Zero)
            return ServiceFailure($"Service manager read unavailable (Win32 {Marshal.GetLastWin32Error()}).");
        IntPtr buffer = IntPtr.Zero, config = IntPtr.Zero;
        try
        {
            buffer = Marshal.AllocHGlobal(ServiceBufferBytes);
            config = Marshal.AllocHGlobal(ConfigBufferBytes);
            uint resume = 0;
            // SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL. Drivers are excluded.
            bool ok = EnumServicesStatusExW(manager, 0, 0x30, 3, buffer,
                ServiceBufferBytes, out _, out uint returned, ref resume, null);
            int error = ok ? 0 : Marshal.GetLastWin32Error();
            if (!ok && error != 234)
                return ServiceFailure($"Service enumeration unavailable (Win32 {error}).");
            token.ThrowIfCancellationRequested();
            if (!ok && returned == 0) return ServiceFailure("Native enumeration exceeded its bounded buffer.");
            int size = Marshal.SizeOf<EnumServiceStatusProcess>();
            if (returned > (uint)(ServiceBufferBytes / size))
                return ServiceFailure("Native enumeration returned an invalid row count.");
            bool truncated = !ok || returned > WindowsStartupReader.RowLimit;
            var rows = new List<StartupEntry>();
            int skipped = 0, configUnavailable = 0;
            int count = (int)Math.Min(returned, (uint)WindowsStartupReader.RowLimit);
            for (int i = 0; i < count; i++)
            {
                token.ThrowIfCancellationRequested();
                var item = Marshal.PtrToStructure<EnumServiceStatusProcess>(IntPtr.Add(buffer, i * size));
                string? name = Marshal.PtrToStringUni(item.ServiceName);
                if (string.IsNullOrWhiteSpace(name)) { skipped++; continue; }
                string? display = Marshal.PtrToStringUni(item.DisplayName);
                string? target = null;
                string context = "Start mode/configuration unavailable.";
                IntPtr service = OpenServiceW(manager, name, 0x0001); // SERVICE_QUERY_CONFIG only
                if (service != IntPtr.Zero)
                {
                    try
                    {
                        if (QueryServiceConfigW(service, config, ConfigBufferBytes, out _))
                        {
                            var details = Marshal.PtrToStructure<QueryServiceConfig>(config);
                            target = StartupTarget.FromCommand(Marshal.PtrToStringUni(details.BinaryPath));
                            context = "Start mode: " + StartMode(details.StartType) + "; arguments omitted.";
                        }
                        else configUnavailable++;
                    }
                    finally { CloseServiceHandle(service); }
                }
                else configUnavailable++;
                rows.Add(new("Service", Clip(name), Clip(display), ServiceState(item.Status.CurrentState),
                    target, context));
            }
            token.ThrowIfCancellationRequested();
            string note = $"Native SCM query: {clock.Elapsed.TotalSeconds:F1}s."
                + (truncated ? " Enumeration/row cap reached." : "")
                + (configUnavailable > 0 ? $" Configuration unavailable for {configUnavailable} retained services." : "");
            return new("Windows services", "Service", true, truncated, skipped, rows, note);
        }
        finally
        {
            if (config != IntPtr.Zero) Marshal.FreeHGlobal(config);
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseServiceHandle(manager);
        }
    }

    private static string StartMode(uint value) => value switch
    {
        0 => "Boot", 1 => "System", 2 => "Automatic", 3 => "Manual", 4 => "Disabled", _ => "Unknown"
    };

    private static string ServiceState(uint value) => value switch
    {
        1 => "Stopped", 2 => "Start pending", 3 => "Stop pending", 4 => "Running",
        5 => "Continue pending", 6 => "Pause pending", 7 => "Paused", _ => "Unknown"
    };

    private static string Clip(string? value) => string.IsNullOrWhiteSpace(value) ? "Unavailable" :
        new string(value.Take(512).Select(c => char.IsControl(c) ? ' ' : c).ToArray());

    private static async Task<(string Text, bool Truncated)> ReadBoundedAsync(StreamReader source, int limit, CancellationToken token)
    {
        var buffer = new char[4096];
        var result = new StringBuilder();
        bool truncated = false;
        int read;
        while ((read = await source.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
        {
            int copy = Math.Min(read, limit - result.Length);
            if (copy > 0) result.Append(buffer, 0, copy);
            if (copy < read) truncated = true;
        }
        return (result.ToString(), truncated);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
            ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EnumServiceStatusProcess
    {
        public IntPtr ServiceName, DisplayName;
        public ServiceStatusProcess Status;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct QueryServiceConfig
    {
        public uint ServiceType, StartType, ErrorControl;
        public IntPtr BinaryPath, LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies, ServiceStartName, DisplayName;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetOEMCP();

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(IntPtr manager, int infoLevel, uint serviceType,
        uint serviceState, IntPtr buffer, uint bufferSize, out uint bytesNeeded, out uint servicesReturned,
        ref uint resume, string? groupName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(IntPtr service, IntPtr buffer, uint bufferSize, out uint bytesNeeded);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
