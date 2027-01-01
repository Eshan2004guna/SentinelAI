using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>On-demand, read-only endpoint and adapter metadata. No remote probes.</summary>
public sealed class WindowsNetworkReader
{
    public const int EndpointLimit = 1000;
    private const int AdapterLimit = 64;
    private const string QueryScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        $VerbosePreference = 'SilentlyContinue'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        function Read-Endpoints([bool]$tcp) {
            try {
                Import-Module (Join-Path $PSHOME 'Modules\NetTCPIP\NetTCPIP.psd1') -ErrorAction Stop
                if ($tcp) {
                    $items = @(NetTCPIP\Get-NetTCPConnection -ErrorAction Stop | Select-Object -First 1001)
                } else {
                    $items = @(NetTCPIP\Get-NetUDPEndpoint -ErrorAction Stop | Select-Object -First 1001)
                }
                $rows = @($items | Select-Object -First 1000 | ForEach-Object {
                    $protocol = 'UDP'; $remote = $null; $remotePort = $null; $state = $null
                    if ($tcp) {
                        $protocol = 'TCP'
                        $remote = [string]$_.RemoteAddress
                        $remotePort = $_.RemotePort
                        $state = [string]$_.State
                    }
                    [ordered]@{
                        Protocol = $protocol
                        LocalAddress = [string]$_.LocalAddress
                        LocalPort = $_.LocalPort
                        RemoteAddress = $remote
                        RemotePort = $remotePort
                        State = $state
                        ProcessId = $_.OwningProcess
                    }
                })
                return [ordered]@{ Available = $true; Truncated = ($items.Count -gt 1000); Rows = $rows; Note = $null }
            } catch {
                return [ordered]@{ Available = $false; Truncated = $false; Rows = @(); Note = 'Windows endpoint query unavailable. Access or provider error.' }
            }
        }
        [ordered]@{
            SchemaVersion = 1
            Tcp = (Read-Endpoints $true)
            Udp = (Read-Endpoints $false)
        } | ConvertTo-Json -Depth 6 -Compress
        """;

    public async Task<NetworkSnapshot> ReadAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var payload = await ReadEndpointsAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        var names = new Dictionary<long, string?>();
        NetworkEndpointQuery Enrich(NetworkEndpointQuery query)
        {
            var rows = query.Rows.Select(row =>
            {
                token.ThrowIfCancellationRequested();
                string? name = null;
                if (row.ProcessId is long id && id > 0 && id <= int.MaxValue)
                {
                    if (!names.TryGetValue(id, out name))
                    {
                        try
                        {
                            using var p = Process.GetProcessById((int)id);
                            name = p.ProcessName;
                        }
                        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException) { }
                        names[id] = name;
                    }
                }
                return row with { ProcessName = name };
            }).ToArray();
            return query with { Rows = rows };
        }

        var tcp = Enrich(payload.Tcp);
        var udp = Enrich(payload.Udp);
        var adapters = new List<NetworkAdapterReading>();
        bool available = false, truncated = false;
        string? note = null;
        try
        {
            var list = NetworkInterface.GetAllNetworkInterfaces();
            truncated = list.Length > AdapterLimit;
            foreach (var adapter in list.Take(AdapterLimit))
            {
                token.ThrowIfCancellationRequested();
                long? received = null, sent = null;
                try
                {
                    var stats = adapter.GetIPStatistics();
                    received = stats.BytesReceived >= 0 ? stats.BytesReceived : null;
                    sent = stats.BytesSent >= 0 ? stats.BytesSent : null;
                }
                catch (Exception ex) when (ex is NetworkInformationException or NotSupportedException or InvalidOperationException) { }
                adapters.Add(new(adapter.Name, adapter.NetworkInterfaceType.ToString(),
                    adapter.OperationalStatus.ToString(), received, sent));
            }
            available = true;
        }
        catch (Exception ex) when (ex is NetworkInformationException or NotSupportedException or InvalidOperationException)
        {
            note = "Adapter metadata unavailable (" + ex.GetType().Name + ").";
            adapters.Clear();
        }
        return new(DateTimeOffset.Now, tcp, udp, available, truncated, adapters, note);
    }

    public static NetworkProviderPayload ParsePayload(string json)
    {
        var parsed = JsonSerializer.Deserialize<NetworkProviderPayload>(json, new JsonSerializerOptions { MaxDepth = 10 });
        if (parsed is not { SchemaVersion: 1 } || parsed.Tcp is null || parsed.Udp is null)
            throw new JsonException("Unexpected network provider schema.");

        NetworkEndpointQuery Validate(NetworkEndpointQuery query, string protocol)
        {
            if (!query.Available) return Unavailable(query.Note ?? "Provider unavailable.");
            if (query.Rows is null || query.Rows.Any(r => r is null || r.Protocol != protocol ||
                r.LocalPort is < 0 or > 65535 || r.RemotePort is < 0 or > 65535 ||
                r.ProcessId is < 0 or > uint.MaxValue))
                return Unavailable("Invalid endpoint metadata.");
            return query with
            {
                Truncated = query.Truncated || query.Rows.Length > EndpointLimit,
                Rows = query.Rows.Take(EndpointLimit).Select(r => protocol == "UDP"
                    ? r with { RemoteAddress = null, RemotePort = null, State = null, ProcessName = null }
                    : r with { ProcessName = null }).ToArray()
            };
        }
        return parsed with { Tcp = Validate(parsed.Tcp, "TCP"), Udp = Validate(parsed.Udp, "UDP") };
    }

    private static NetworkEndpointQuery Unavailable(string note) => new() { Note = note };
    private static NetworkProviderPayload Failed(string note) => new()
    {
        SchemaVersion = 1, Tcp = Unavailable(note), Udp = Unavailable(note)
    };

    private static async Task<NetworkProviderPayload> ReadEndpointsAsync(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return Failed("Windows endpoint provider required.");
        string executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(executable)) return Failed("System Windows PowerShell unavailable.");

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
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
        bool started = false;
        try
        {
            token.ThrowIfCancellationRequested();
            started = reader.Start();
            if (!started) return Failed("Endpoint query could not start.");
            var output = ReadBoundedAsync(reader.StandardOutput, 2_000_000, deadline.Token);
            var error = ReadBoundedAsync(reader.StandardError, 4096, deadline.Token);
            await Task.WhenAll(output, error, reader.WaitForExitAsync(deadline.Token))
                .WaitAsync(deadline.Token).ConfigureAwait(false);
            var (json, truncated) = await output.ConfigureAwait(false);
            if (reader.ExitCode != 0 || truncated) return Failed("Endpoint query did not return complete metadata.");
            return ParsePayload(json);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return Failed("Endpoint query timed out."); }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException or
            UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return Failed("Endpoint provider unavailable (" + ex.GetType().Name + ").");
        }
        finally
        {
            // Only stop the child metadata query; never stop an observed process.
            if (started)
            {
                try { if (!reader.HasExited) reader.Kill(); }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
            }
        }
    }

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
}
