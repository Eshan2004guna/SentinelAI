using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>
/// Explicit, local read-only queries to Microsoft's system-supplied Defender module.
/// No scan launch, configuration, exclusions, elevation, remediation, or user-supplied script.
/// </summary>
public sealed class WindowsDefenderReader
{
    private const int MaxOutputChars = 2 * 1024 * 1024;
    private const int MaxRecords = 100;

    // Fixed script; paths or text from the UI are never inserted into it.
    private const string QueryScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        $VerbosePreference = 'SilentlyContinue'
        $InformationPreference = 'SilentlyContinue'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

        function Clip-Text($value, [int]$limit = 512) {
            if ($null -eq $value) { return $null }
            $text = [string]$value
            if ($text.Length -gt $limit) { return $text.Substring(0, $limit) }
            return $text
        }
        function Iso-Time($value) {
            if ($null -eq $value) { return $null }
            try { return ([datetime]$value).ToUniversalTime().ToString('o',[cultureinfo]::InvariantCulture) }
            catch { return $null }
        }
        function Limited-Resources($values) {
            $values | Where-Object { $null -ne $_ } | Select-Object -First 5 |
                ForEach-Object { Clip-Text $_ 512 }
        }
        function Safe-Error($record) {
            $code = Clip-Text $record.FullyQualifiedErrorId 160
            if ([string]::IsNullOrWhiteSpace($code)) { return 'Provider query failed.' }
            return ('Provider query failed: ' + $code)
        }
        $packet = [ordered]@{
            SchemaVersion = 1
            StatusRead = $false
            ThreatsRead = $false
            DetectionsRead = $false
            Status = $null
            Threats = @()
            Detections = @()
            ThreatsTruncated = $false
            DetectionsTruncated = $false
            StatusError = $null
            ThreatsError = $null
            DetectionsError = $null
        }
        try {
            $manifest = Join-Path $PSHOME 'Modules\Defender\Defender.psd1'
            Import-Module -Name $manifest -ErrorAction Stop | Out-Null
        }
        catch {
            $reason = 'Windows Defender module unavailable or blocked. ' + (Safe-Error $_)
            $packet.StatusError = $reason
            $packet.ThreatsError = $reason
            $packet.DetectionsError = $reason
            $packet | ConvertTo-Json -Depth 7 -Compress
            exit 0
        }
        try {
            $s = Defender\Get-MpComputerStatus -ErrorAction Stop | Select-Object -First 1
            if ($null -eq $s) { throw 'No protection status was returned.' }
            $packet.Status = [ordered]@{
                AntivirusEnabled = $s.AntivirusEnabled
                RealTimeProtectionEnabled = $s.RealTimeProtectionEnabled
                AMServiceEnabled = $s.AMServiceEnabled
                BehaviorMonitorEnabled = $s.BehaviorMonitorEnabled
                AntivirusSignatureOutOfDate = $s.DefenderSignaturesOutOfDate
                AMRunningMode = (Clip-Text $s.AMRunningMode 100)
                AntivirusSignatureVersion = (Clip-Text $s.AntivirusSignatureVersion 100)
                AntivirusSignatureLastUpdated = (Iso-Time $s.AntivirusSignatureLastUpdated)
                AMEngineVersion = (Clip-Text $s.AMEngineVersion 100)
                QuickScanEndTime = (Iso-Time $s.QuickScanEndTime)
                FullScanEndTime = (Iso-Time $s.FullScanEndTime)
            }
            $packet.StatusRead = $true
        }
        catch { $packet.StatusError = Safe-Error $_ }
        try {
            $raw = @(Defender\Get-MpThreat -ErrorAction Stop | Select-Object -First 101)
            $packet.ThreatsTruncated = $raw.Count -gt 100
            $packet.Threats = @($raw | Select-Object -First 100 | ForEach-Object {
                [ordered]@{
                    ThreatId = (Clip-Text $_.ThreatID 64)
                    Name = (Clip-Text $_.ThreatName 256)
                    SeverityCode = (Clip-Text $_.SeverityID 32)
                    CategoryCode = (Clip-Text $_.CategoryID 32)
                    IsActive = $_.IsActive
                    DidThreatExecute = $_.DidThreatExecute
                    Resources = @(Limited-Resources $_.Resources)
                }
            })
            $packet.ThreatsRead = $true
        }
        catch { $packet.ThreatsError = Safe-Error $_ }
        try {
            $raw = @(Defender\Get-MpThreatDetection -ErrorAction Stop | Select-Object -First 101)
            $packet.DetectionsTruncated = $raw.Count -gt 100
            $packet.Detections = @($raw | Select-Object -First 100 | ForEach-Object {
                [ordered]@{
                    ThreatId = (Clip-Text $_.ThreatID 64)
                    DetectionId = (Clip-Text $_.DetectionID 128)
                    InitialDetectionTime = (Iso-Time $_.InitialDetectionTime)
                    RemediationTime = (Iso-Time $_.RemediationTime)
                    StatusCode = (Clip-Text $_.ThreatStatusID 32)
                    ActionSuccess = $_.ActionSuccess
                    ErrorCode = (Clip-Text $_.ThreatStatusErrorCode 32)
                    Resources = @(Limited-Resources $_.Resources)
                }
            })
            $packet.DetectionsRead = $true
        }
        catch { $packet.DetectionsError = Safe-Error $_ }
        $packet | ConvertTo-Json -Depth 7 -Compress
        """;

    public async Task<DefenderSnapshot> ReadAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return DefenderSnapshot.Unavailable("Windows is required.");
        string executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(executable))
            return DefenderSnapshot.Unavailable("System Windows PowerShell was not found.");

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", QueryScript })
            process.StartInfo.ArgumentList.Add(arg);

        bool started = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            started = process.Start();
            if (!started) return DefenderSnapshot.Unavailable("Could not start the local provider query.");
            var output = ReadBoundedAsync(process.StandardOutput, MaxOutputChars, deadline.Token);
            var error = ReadBoundedAsync(process.StandardError, 4096, deadline.Token);
            var exit = process.WaitForExitAsync(deadline.Token);
            await Task.WhenAll(output, error, exit).WaitAsync(deadline.Token).ConfigureAwait(false);
            var (json, truncated) = await output.ConfigureAwait(false);
            if (process.ExitCode != 0 || truncated)
                return DefenderSnapshot.Unavailable("Provider query did not return a complete response.");
            return ParsePayload(json);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            return DefenderSnapshot.Unavailable("Provider query timed out. Check Windows Security and try again.");
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException or
            UnauthorizedAccessException or JsonException or NotSupportedException || ex is InvalidDataException)
        {
            return DefenderSnapshot.Unavailable($"Provider response unavailable ({ex.GetType().Name}).");
        }
        finally
        {
            // Only the read-only PowerShell instance started above, not Defender or a system process.
            if (started)
            {
                try { if (!process.HasExited) process.Kill(); }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
            }
        }
    }

    public static DefenderSnapshot ParsePayload(string json)
    {
        var payload = JsonSerializer.Deserialize<DefenderSnapshot>(json, new JsonSerializerOptions { MaxDepth = 12 })
            ?? throw new InvalidDataException("Empty provider response.");
        if (payload.SchemaVersion != 1)
            throw new InvalidDataException("Unexpected provider response schema.");
        if (payload.StatusRead && payload.Status is null)
            throw new InvalidDataException("Missing protection status.");

        var threats = payload.Threats ?? Array.Empty<DefenderThreatRecord>();
        var detections = payload.Detections ?? Array.Empty<DefenderDetectionRecord>();
        if ((payload.ThreatsRead && payload.Threats is null) ||
            (payload.DetectionsRead && payload.Detections is null) ||
            threats.Any(t => t is null) || detections.Any(d => d is null))
            throw new InvalidDataException("Invalid provider records.");

        return payload with
        {
            Status = payload.StatusRead ? payload.Status : null,
            Threats = payload.ThreatsRead ? threats.Take(MaxRecords).ToArray() : Array.Empty<DefenderThreatRecord>(),
            Detections = payload.DetectionsRead ? detections.Take(MaxRecords).ToArray() : Array.Empty<DefenderDetectionRecord>(),
            ThreatsTruncated = payload.ThreatsRead && (payload.ThreatsTruncated || threats.Length > MaxRecords),
            DetectionsTruncated = payload.DetectionsRead && (payload.DetectionsTruncated || detections.Length > MaxRecords),
            ReadAt = DateTimeOffset.Now
        };
    }

    private static async Task<(string Text, bool Truncated)> ReadBoundedAsync(
        StreamReader reader, int limit, CancellationToken token)
    {
        var buffer = new char[4096];
        var result = new StringBuilder();
        bool truncated = false;
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
        {
            int copy = Math.Min(read, limit - result.Length);
            if (copy > 0) result.Append(buffer, 0, copy);
            if (copy < read) truncated = true;
        }
        return (result.ToString(), truncated);
    }
}
