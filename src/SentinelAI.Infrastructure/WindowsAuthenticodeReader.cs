using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>Native Windows Authenticode query. The path is passed as data, not command text.</summary>
internal sealed class WindowsAuthenticodeReader
{
    private const string QueryScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        $VerbosePreference = 'SilentlyContinue'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        function Clip($value, [int]$limit = 512) {
            if ($null -eq $value) { return $null }
            $text = [string]$value
            if ($text.Length -gt $limit) { return $text.Substring(0,$limit) }
            return $text
        }
        $path = $env:SENTINELAI_INSPECT_PATH
        if ([string]::IsNullOrWhiteSpace($path)) { throw 'No inspection path.' }
        $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        $signer = $null
        if ($null -ne $signature.SignerCertificate) { $signer = Clip $signature.SignerCertificate.Subject 512 }
        [ordered]@{
            SchemaVersion = 1
            Status = (Clip $signature.Status 128)
            SignerSubject = $signer
            SignatureType = (Clip $signature.SignatureType 128)
            StatusMessage = (Clip $signature.StatusMessage 512)
        } | ConvertTo-Json -Depth 4 -Compress
        """;

    public async Task<AuthenticodeReading> ReadAsync(string path, CancellationToken cancellationToken)
    {
        string executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(executable)) return Unavailable("System Windows PowerShell unavailable.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        using var reader = new Process
        {
            StartInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
                RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", QueryScript })
            reader.StartInfo.ArgumentList.Add(arg);
        reader.StartInfo.Environment["SENTINELAI_INSPECT_PATH"] = path;
        bool started = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            started = reader.Start();
            if (!started) return Unavailable("Signature provider process could not start.");
            var output = ReadBoundedAsync(reader.StandardOutput, 16384, deadline.Token);
            var error = ReadBoundedAsync(reader.StandardError, 4096, deadline.Token);
            await Task.WhenAll(output, error, reader.WaitForExitAsync(deadline.Token))
                .WaitAsync(deadline.Token).ConfigureAwait(false);
            var (json, truncated) = await output.ConfigureAwait(false);
            if (reader.ExitCode != 0 || truncated)
                return Unavailable("Signature query did not return a complete response.");
            var parsed = JsonSerializer.Deserialize<AuthenticodeReading>(json, new JsonSerializerOptions { MaxDepth = 6 });
            return parsed is { SchemaVersion: 1 } && !string.IsNullOrWhiteSpace(parsed.Status)
                ? parsed : Unavailable("Unexpected signature-provider response.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return Unavailable("Signature query timed out."); }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException or
            UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return Unavailable($"Signature query unavailable ({ex.GetType().Name}).");
        }
        finally
        {
            // Stop only the child query that SentinelAI started, never the inspected process.
            if (started)
            {
                try { if (!reader.HasExited) reader.Kill(); }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
            }
        }
    }

    private static AuthenticodeReading Unavailable(string reason) =>
        new() { SchemaVersion = 1, Status = "Unavailable", StatusMessage = reason };

    private static async Task<(string Text, bool Truncated)> ReadBoundedAsync(StreamReader source, int limit, CancellationToken token)
    {
        var buffer = new char[1024];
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
}
