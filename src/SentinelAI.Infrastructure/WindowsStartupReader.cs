using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>Local, read-only startup and configuration inventory. Does not change or execute entries.</summary>
public sealed class WindowsStartupReader
{
    public const int RowLimit = 500;
    public const long MaxInspectableBytes = 64L * 1024 * 1024;
    private const FileAttributes ExcludedFlags = FileAttributes.ReparsePoint | FileAttributes.Offline |
        FileAttributes.Device | (FileAttributes)0x00440000;

    public async Task<StartupSnapshot> ReadAsync(CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows required.");
        var sources = new List<StartupSource>();
        // HKCU startup view is shared on normal Windows; native view only to avoid duplicate rows.
        var native = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32;
        foreach (string leaf in new[] { "Run", "RunOnce" })
        {
            token.ThrowIfCancellationRequested();
            sources.Add(ReadRegistry(RegistryHive.CurrentUser, native, leaf, token));
            sources.Add(ReadRegistry(RegistryHive.LocalMachine, native, leaf, token));
            if (Environment.Is64BitOperatingSystem)
                sources.Add(ReadRegistry(RegistryHive.LocalMachine, RegistryView.Registry32, leaf, token));
        }
        sources.Add(ReadFolder(Environment.SpecialFolder.Startup, "Current user Startup folder", token));
        sources.Add(ReadFolder(Environment.SpecialFolder.CommonStartup, "Common Startup folder", token));
        var other = await WindowsNativeStartupReader.ReadAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        sources.AddRange(other);
        return new(DateTimeOffset.Now, sources);
    }

    [SupportedOSPlatform("windows")]
    private static StartupSource ReadRegistry(RegistryHive hive, RegistryView view, string leaf, CancellationToken token)
    {
        string name = $"{hive} · {view} · {leaf}";
        const string category = "Registry";
        try
        {
            string subkey = @"Software\Microsoft\Windows\CurrentVersion\" + leaf;
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var key = root.OpenSubKey(subkey, writable: false);
            if (key is null) return new(name, category, true, false, 0, Array.Empty<StartupEntry>(), "Key not present.");
            var names = key.GetValueNames();
            var rows = new List<StartupEntry>();
            int skipped = 0;
            foreach (string valueName in names.Take(RowLimit))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    var kind = key.GetValueKind(valueName);
                    string? raw = kind is RegistryValueKind.String or RegistryValueKind.ExpandString
                        ? key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string : null;
                    rows.Add(new(category, valueName.Length == 0 ? "(Default)" : Clip(valueName), name,
                        "Entry present", StartupTarget.FromCommand(raw),
                        "Registration only; startup enablement and execution are not confirmed. Arguments omitted."));
                }
                catch (Exception ex) when (Expected(ex)) { skipped++; }
            }
            return new(name, category, true, names.Length > RowLimit, skipped, rows);
        }
        catch (Exception ex) when (Expected(ex))
        {
            return Failed(name, category, $"Registry read unavailable ({ex.GetType().Name}).");
        }
    }

    private static StartupSource ReadFolder(Environment.SpecialFolder folder, string name, CancellationToken token)
    {
        const string category = "Startup folder";
        try
        {
            string path = Environment.GetFolderPath(folder, Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrWhiteSpace(path)) return Failed(name, category, "Folder location unavailable.");
            if (!IsEligibleLocalPath(path, directory: true))
                return Failed(name, category, "Folder missing or not an eligible fixed-drive folder.");
            var rows = new List<StartupEntry>();
            int skipped = 0, seen = 0;
            foreach (string file in Directory.EnumerateFileSystemEntries(path).Take(RowLimit + 1))
            {
                token.ThrowIfCancellationRequested();
                if (++seen > RowLimit) break;
                try
                {
                    var attrs = File.GetAttributes(file);
                    if ((attrs & (ExcludedFlags | FileAttributes.Directory)) != 0) { skipped++; continue; }
                    rows.Add(new(category, Path.GetFileName(file), path, "Entry present", StartupTarget.FromPath(file),
                        "Folder item only. Shortcuts and non-EXE files are not resolved or executed."));
                }
                catch (Exception ex) when (Expected(ex)) { skipped++; }
            }
            return new(name, category, true, seen > RowLimit, skipped, rows);
        }
        catch (Exception ex) when (Expected(ex))
        {
            return Failed(name, category, $"Folder inventory unavailable ({ex.GetType().Name}).");
        }
    }

    public static IReadOnlyList<StartupSource> ParseProviderPayload(string json)
    {
        var payload = JsonSerializer.Deserialize<StartupProviderPayload>(json, new JsonSerializerOptions { MaxDepth = 10 });
        if (payload is not { SchemaVersion: 1 } || payload.Tasks is null || payload.Services is null)
            throw new JsonException("Unexpected startup provider schema.");
        StartupSource Map(StartupProviderQuery query, string name, string category, bool task)
        {
            if (!query.Available || query.Rows is null)
                return Failed(name, category, query.Note ?? "Provider unavailable.");
            var rows = new List<StartupEntry>();
            int skipped = 0;
            foreach (var row in query.Rows.Take(RowLimit))
            {
                if (row is null || string.IsNullOrWhiteSpace(row.Name)) { skipped++; continue; }
                rows.Add(new(category, Clip(row.Name), Clip(row.Location), Clip(row.State),
                    task ? StartupTarget.FromPath(row.RawTarget) : StartupTarget.FromCommand(row.RawTarget),
                    Clip(row.Context)));
            }
            return new(name, category, true, query.Truncated || query.Rows.Length > RowLimit, skipped, rows);
        }
        return new[]
        {
            Map(payload.Tasks, "Task Scheduler", "Scheduled task", true),
            Map(payload.Services, "Windows services", "Service", false)
        };
    }

    private static StartupSource Failed(string name, string category, string note) =>
        new(name, category, false, false, 0, Array.Empty<StartupEntry>(), note);

    private static string Clip(string? value) => string.IsNullOrWhiteSpace(value) ? "Unavailable" :
        new string(value.Take(512).Select(c => char.IsControl(c) ? ' ' : c).ToArray());

    public async Task<StartupExecutableReading> InspectAsync(StartupEntry entry, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        string? path = StartupTarget.FromPath(entry.Target);
        long? length = null;
        StartupExecutableReading Reject(string note) => new(path, length, null, null, note);
        if (!OperatingSystem.IsWindows() || path is null)
            return Reject("No explicit absolute EXE target is available.");
        try
        {
            path = Path.GetFullPath(path);
            if (!IsEligibleLocalPath(path, directory: false))
                return Reject("Target is missing or not an eligible ordinary fixed-drive file.");
            var info = new FileInfo(path);
            length = info.Length;
            DateTime stamp = info.LastWriteTimeUtc;
            if (length < 0 || length > MaxInspectableBytes)
                return Reject("File exceeds the 64 MiB inspection budget.");
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[65536];
            long total = 0;
            while (total < length.Value)
            {
                token.ThrowIfCancellationRequested();
                int count = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length.Value - total)), token)
                    .ConfigureAwait(false);
                if (count == 0) return Reject("File changed or became unreadable.");
                hasher.AppendData(buffer, 0, count);
                total += count;
            }
            string hash = Convert.ToHexString(hasher.GetHashAndReset());
            bool StillSame()
            {
                info.Refresh();
                return info.Exists && info.Length == length && info.LastWriteTimeUtc == stamp &&
                    stream.Length == length && IsEligibleLocalPath(path, directory: false);
            }
            if (!StillSame()) return Reject("File metadata changed; result discarded.");
            var signature = await new WindowsAuthenticodeReader().ReadAsync(path, token).ConfigureAwait(false);
            if (!StillSame()) return Reject("File metadata changed during signing check; result discarded.");
            return new(path, length, hash, signature,
                "Read-only inspection of a path candidate at inspection time. Not proof that this executable runs, nor a malware verdict. Signature checks may use OS-managed certificate infrastructure.");
        }
        catch (Exception ex) when (Expected(ex))
        {
            return Reject($"File inspection unavailable ({ex.GetType().Name}).");
        }
    }

    // First check ancestors from the drive root, before querying descendants.
    // This is best effort, not a race-proof security boundary.
    private static bool IsEligibleLocalPath(string path, bool directory)
    {
        string full = Path.GetFullPath(path);
        string? root = Path.GetPathRoot(full);
        if (root is null || root.Length != 3 || root[1] != ':' || root[2] != '\\' ||
            new DriveInfo(root).DriveType != DriveType.Fixed) return false;
        var parts = full[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        string current = root;
        if ((File.GetAttributes(root) & ExcludedFlags) != 0) return false;
        for (int i = 0; i < parts.Length; i++)
        {
            current = Path.Combine(current, parts[i]);
            FileAttributes attr = File.GetAttributes(current);
            bool shouldBeDirectory = i != parts.Length - 1 || directory;
            if ((attr & ExcludedFlags) != 0 || ((attr & FileAttributes.Directory) != 0) != shouldBeDirectory)
                return false;
        }
        return parts.Length > 0 || directory;
    }

    private static bool Expected(Exception ex) => ex is Win32Exception or InvalidOperationException or
        UnauthorizedAccessException or NotSupportedException or IOException or ArgumentException or System.Security.SecurityException;

}
