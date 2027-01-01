using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace SentinelAI.Core;

public sealed record NetworkEndpoint
{
    public string? Protocol { get; init; }
    public string? LocalAddress { get; init; }
    public int? LocalPort { get; init; }
    public string? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    public string? State { get; init; }
    public long? ProcessId { get; init; }
    public string? ProcessName { get; init; }

    public bool IsWildcardListener => Protocol == "TCP" &&
        string.Equals(State, "Listen", StringComparison.OrdinalIgnoreCase) &&
        NetworkAddressScope.Classify(LocalAddress) == "Unspecified";
    public bool IsEstablished => Protocol == "TCP" &&
        string.Equals(State, "Established", StringComparison.OrdinalIgnoreCase);
    public string Scope => Protocol != "TCP" ? "Peer not reported" :
        NetworkAddressScope.Classify(RemoteAddress);
    public string Observation => IsWildcardListener ? "Wildcard TCP listener" :
        Protocol == "UDP" && NetworkAddressScope.Classify(LocalAddress) == "Unspecified"
            ? "Wildcard UDP binding" : "None classified";
}

public static class NetworkAddressScope
{
    public static string Classify(string? text)
    {
        if (!IPAddress.TryParse(text, out var ip)) return "Unavailable";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return "Unspecified";
        if (IPAddress.IsLoopback(ip)) return "Loopback";
        byte[] b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                (b[0] == 192 && b[1] == 168)) return "Private IPv4";
            if (b[0] == 169 && b[1] == 254) return "Link-local";
            if (b[0] == 100 && b[1] is >= 64 and <= 127) return "Shared address space";
            if (b[0] is >= 224 and <= 239) return "Multicast";
            if (ip.Equals(IPAddress.Broadcast)) return "Broadcast";
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal) return "Link-local";
            if (ip.IsIPv6Multicast) return "Multicast";
            if ((b[0] & 0xFE) == 0xFC) return "Unique-local IPv6";
        }
        return "Other address";
    }
}

public sealed record NetworkEndpointQuery
{
    [JsonRequired]
    public bool Available { get; init; }
    public bool Truncated { get; init; }
    public string? Note { get; init; }
    [JsonRequired]
    public NetworkEndpoint[] Rows { get; init; } = Array.Empty<NetworkEndpoint>();
}

public sealed record NetworkProviderPayload
{
    public int SchemaVersion { get; init; }
    [JsonRequired]
    public NetworkEndpointQuery Tcp { get; init; } = new();
    [JsonRequired]
    public NetworkEndpointQuery Udp { get; init; } = new();
}

public sealed record NetworkAdapterReading(string Name, string Type, string Status,
    long? BytesReceived, long? BytesSent);

public sealed record NetworkSnapshot(DateTimeOffset CapturedAt,
    NetworkEndpointQuery Tcp, NetworkEndpointQuery Udp, bool AdaptersAvailable,
    bool AdaptersTruncated, IReadOnlyList<NetworkAdapterReading> Adapters, string? AdapterNote);
