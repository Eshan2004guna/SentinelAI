using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using SentinelAI.Core;

namespace SentinelAI.Security;

/// <summary>
/// Local read-only inventory and weak filename/content-prefix indicators.
/// Never executes, modifies, extracts, quarantines or classifies files as malware.
/// Reparse and offline entries are skipped on a best-effort basis; zero indicators is not a clean verdict.
/// </summary>
public sealed class FileInventoryScanner
{
    public const int MaxVisibleResults = 200;
    private const int BufferSize = 64 * 1024;
    private const FileAttributes RecallFlags = (FileAttributes)0x00440000;
    private static readonly HashSet<string> RunnableExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk" };
    private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".zip" };
    private static readonly HashSet<string> ExpectedMzExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".drv", ".mui", ".efi", ".pyd" };

    public FileScanReport Scan(IReadOnlyList<string> roots, FileScanMode mode, ScanLimits limits,
        IProgress<FileScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(limits);
        if (limits.MaxFiles <= 0 || limits.MaxDirectories <= 0 || limits.MaxFileBytes <= 0 || limits.MaxTotalBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(limits));

        var start = DateTimeOffset.Now;
        int examined = 0, hashed = 0, directories = 0, skipped = 0, errors = 0, indicators = 0;
        long bytes = 0;
        long entriesSeen = 0;
        string? limitReason = null;
        bool cancelled = false;
        var ordinary = new List<FileScanObservation>();
        var flagged = new List<FileScanObservation>();
        var pending = new Stack<string>();
        var queued = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var uniqueRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new byte[BufferSize];
        var updateClock = Stopwatch.StartNew();

        FileScanProgress Snapshot() => new(examined, hashed, directories, skipped, errors, indicators, bytes);
        void Publish(bool force = false)
        {
            if (force || updateClock.ElapsedMilliseconds >= 150)
            {
                progress?.Report(Snapshot());
                updateClock.Restart();
            }
        }
        bool CheckBudget()
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (examined >= limits.MaxFiles) limitReason ??= "File count budget reached.";
            else if (bytes >= limits.MaxTotalBytes) limitReason ??= "Read-byte budget reached.";
            else if (entriesSeen >= (long)limits.MaxFiles + limits.MaxDirectories)
                limitReason ??= "Traversal entry budget reached.";
            return limitReason is null;
        }

        void ReadFile(string path)
        {
            if (!CheckBudget()) return;
            examined++;
            try
            {
                var attrs = File.GetAttributes(path);
                if (IsExcluded(attrs) || attrs.HasFlag(FileAttributes.Directory))
                {
                    skipped++;
                    return;
                }

                var info = new FileInfo(path);
                long size = info.Length;
                DateTime modified = info.LastWriteTimeUtc;
                if (size < 0 || size > limits.MaxFileBytes || size > limits.MaxTotalBytes - bytes)
                {
                    skipped++;
                    return;
                }

                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, BufferSize, FileOptions.SequentialScan);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long readForFile = 0;
                byte first = 0, second = 0;
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    // Both budgets also apply if a file changes size during reading.
                    long remaining = Math.Min(limits.MaxTotalBytes - bytes, limits.MaxFileBytes - readForFile);
                    if (remaining <= 0)
                    {
                        if (stream.Position < stream.Length)
                        {
                            skipped++;
                            return;
                        }
                        break;
                    }
                    int read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
                    if (read == 0) break;
                    if (readForFile == 0) first = buffer[0];
                    if (readForFile == 0 && read >= 2) second = buffer[1];
                    else if (readForFile == 1) second = buffer[0];
                    readForFile += read;
                    bytes += read;
                    hash.AppendData(buffer, 0, read);
                    Publish();
                }
                info.Refresh();
                if (!info.Exists || info.Length != size || info.LastWriteTimeUtc != modified || readForFile != size)
                {
                    skipped++;
                    return;
                }

                var hints = GetIndicators(path, readForFile >= 2 && first == (byte)'M' && second == (byte)'Z');
                var observation = new FileScanObservation(path, readForFile, modified,
                    Convert.ToHexString(hash.GetHashAndReset()), hints);
                hashed++;
                if (hints.Count > 0)
                {
                    indicators++;
                    if (flagged.Count < MaxVisibleResults) flagged.Add(observation);
                }
                else if (ordinary.Count < MaxVisibleResults) ordinary.Add(observation);
            }
            catch (Exception ex) when (IsExpectedFileError(ex)) { errors++; }
            finally { Publish(); }
        }

        void VisitEntry(string path)
        {
            if (!CheckBudget()) return;
            try
            {
                var attrs = File.GetAttributes(path);
                if (IsExcluded(attrs))
                {
                    skipped++;
                    return;
                }
                if (attrs.HasFlag(FileAttributes.Directory))
                {
                    if (queued.Contains(path)) return;
                    if (queued.Count >= limits.MaxDirectories)
                    {
                        limitReason ??= "Directory count budget reached.";
                        return;
                    }
                    queued.Add(path);
                    pending.Push(path);
                }
                else ReadFile(path);
            }
            catch (Exception ex) when (IsExpectedFileError(ex)) { errors++; }
            finally { Publish(); }
        }

        try
        {
            foreach (string raw in roots)
            {
                if (!CheckBudget()) break;
                try
                {
                    string path = Path.GetFullPath(raw);
                    if (!uniqueRoots.Add(path)) continue;
                    if (!IsLocalOrdinaryPath(path))
                    {
                        skipped++;
                        continue;
                    }
                    VisitEntry(path);
                }
                catch (Exception ex) when (IsExpectedFileError(ex)) { errors++; }
            }

            while (pending.Count > 0 && CheckBudget())
            {
                string directory = pending.Pop();
                try
                {
                    var attrs = File.GetAttributes(directory);
                    if (IsExcluded(attrs) || !attrs.HasFlag(FileAttributes.Directory))
                    {
                        skipped++;
                        continue;
                    }
                    directories++;
                    foreach (string path in Directory.EnumerateFileSystemEntries(directory))
                    {
                        if (!CheckBudget()) break;
                        VisitEntry(path);
                        entriesSeen++;
                        if (limitReason is not null) break;
                    }
                }
                catch (Exception ex) when (IsExpectedFileError(ex)) { errors++; }
                finally { Publish(); }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { cancelled = true; }

        Publish(true);
        var outcome = cancelled ? FileScanOutcome.Cancelled :
            limitReason is not null ? FileScanOutcome.Limited : FileScanOutcome.Completed;
        return new FileScanReport(mode, start, DateTimeOffset.Now, outcome, limitReason, Snapshot(),
            flagged.Concat(ordinary).Take(MaxVisibleResults).ToArray());
    }

    private static bool IsExcluded(FileAttributes attrs) =>
        (attrs & (FileAttributes.ReparsePoint | FileAttributes.Offline | RecallFlags | FileAttributes.Device)) != 0;

    private static bool IsLocalOrdinaryPath(string fullPath)
    {
        // Do not follow UNC paths, device namespaces, remote mapped drives, or
        // selected roots whose ancestor is a junction/symlink/cloud placeholder.
        if (!OperatingSystem.IsWindows()) return false;
        string? root = Path.GetPathRoot(fullPath);
        if (root is null || root.Length != 3 || root[1] != ':' || root[2] != '\\') return false;
        var drive = new DriveInfo(root);
        if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable)) return false;
        string? current = fullPath;
        while (current is not null)
        {
            if (IsExcluded(File.GetAttributes(current))) return false;
            current = Path.GetDirectoryName(current);
        }
        return true;
    }

    private static IReadOnlyList<string> GetIndicators(string path, bool mzPrefix)
    {
        var items = new List<string>(2);
        string extension = Path.GetExtension(path);
        string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(path));
        if (RunnableExtensions.Contains(extension) && DocumentExtensions.Contains(inner))
            items.Add("Document-like double extension followed by runnable extension");
        if (mzPrefix && !ExpectedMzExtensions.Contains(extension))
            items.Add("MZ byte prefix under an unexpected extension (not a PE validation)");
        return items.ToArray();
    }

    private static bool IsExpectedFileError(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException;
}
