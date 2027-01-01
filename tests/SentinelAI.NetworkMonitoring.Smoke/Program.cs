using System.Text.Json;
using SentinelAI.Core;
using SentinelAI.Infrastructure;

static void Check(bool condition, string message)
{
    if (!condition) throw new Exception("FAIL: " + message);
    Console.WriteLine("PASS: " + message);
}

Check(NetworkAddressScope.Classify("127.0.0.1") == "Loopback" &&
      NetworkAddressScope.Classify("::1") == "Loopback", "IPv4 and IPv6 loopback");
Check(NetworkAddressScope.Classify("0.0.0.0") == "Unspecified" &&
      NetworkAddressScope.Classify("::") == "Unspecified", "Wildcard address classification");
Check(NetworkAddressScope.Classify("172.16.5.1") == "Private IPv4" &&
      NetworkAddressScope.Classify("172.32.5.1") == "Other address" &&
      NetworkAddressScope.Classify("::ffff:192.168.0.1") == "Private IPv4", "Private IPv4 and mapped address");
Check(NetworkAddressScope.Classify("169.254.2.3") == "Link-local" &&
      NetworkAddressScope.Classify("fe80::1") == "Link-local" &&
      NetworkAddressScope.Classify("fd00::1") == "Unique-local IPv6", "Local IPv4 and IPv6 scopes");
Check(NetworkAddressScope.Classify("100.64.1.2") == "Shared address space" &&
      NetworkAddressScope.Classify("224.0.0.1") == "Multicast" &&
      NetworkAddressScope.Classify("ff02::1") == "Multicast", "Shared and multicast scope");
Check(NetworkAddressScope.Classify(null) == "Unavailable" &&
      NetworkAddressScope.Classify("not an address") == "Unavailable", "Missing/invalid scope");
var listener = new NetworkEndpoint { Protocol = "TCP", LocalAddress = "::", LocalPort = 12345, State = "Listen" };
Check(listener.IsWildcardListener && !(listener with { LocalAddress = "127.0.0.1" }).IsWildcardListener,
    "Wildcard listener requires unspecified local address");
Check(!(listener with { Protocol = "UDP" }).IsWildcardListener &&
      (listener with { Protocol = "UDP" }).Observation == "Wildcard UDP binding",
    "UDP binding is not a TCP listener");
Check((listener with { State = "Established" }).IsEstablished &&
      !(listener with { State = "Established" }).IsWildcardListener, "TCP state distinction");

const string fixture = """
    {"SchemaVersion":1,
     "Tcp":{"Available":true,"Truncated":false,"Rows":[]},
     "Udp":{"Available":false,"Truncated":false,"Rows":[],"Note":"Unavailable"}}
    """;
var parsed = WindowsNetworkReader.ParsePayload(fixture);
Check(parsed.Tcp.Available && parsed.Tcp.Rows.Length == 0 && !parsed.Udp.Available,
    "Successful empty result distinct from unavailable provider");
var sample = new NetworkProviderPayload
{
    SchemaVersion = 1,
    Tcp = new() { Available = true, Rows = Enumerable.Repeat(listener, 1005).ToArray() },
    Udp = new() { Available = true, Rows = new[] { listener with { Protocol = "UDP", RemoteAddress = "192.0.2.1", RemotePort = 80 } } }
};
var bounded = WindowsNetworkReader.ParsePayload(JsonSerializer.Serialize(sample));
Check(bounded.Tcp.Truncated && bounded.Tcp.Rows.Length == WindowsNetworkReader.EndpointLimit,
    "Endpoint cap and truncation");
Check(bounded.Udp.Rows[0].RemoteAddress is null && bounded.Udp.Rows[0].RemotePort is null &&
      bounded.Udp.Rows[0].State is null, "UDP does not invent remote peers or TCP state");
var invalid = sample with { Tcp = new() { Available = true, Rows = new[] { listener with { LocalPort = 70000 } } } };
Check(!WindowsNetworkReader.ParsePayload(JsonSerializer.Serialize(invalid)).Tcp.Available, "Invalid port rejects provider rows");
try
{
    WindowsNetworkReader.ParsePayload(fixture.Replace("\"SchemaVersion\":1", "\"SchemaVersion\":99"));
    throw new Exception("FAIL: invalid schema accepted");
}
catch (JsonException) { Console.WriteLine("PASS: Unexpected schema rejected"); }
try
{
    WindowsNetworkReader.ParsePayload("""{"SchemaVersion":1,"Tcp":{"Available":true},"Udp":{"Available":false,"Rows":[]}}""");
    throw new Exception("FAIL: missing rows accepted");
}
catch (JsonException) { Console.WriteLine("PASS: Missing rows rejected"); }
using (var cancelled = new CancellationTokenSource())
{
    cancelled.Cancel();
    try
    {
        await new WindowsNetworkReader().ReadAsync(cancelled.Token);
        throw new Exception("FAIL: cancellation not observed");
    }
    catch (OperationCanceledException) { Console.WriteLine("PASS: Pre-cancelled capture"); }
}
Console.WriteLine("Synthetic network monitoring smoke checks passed.");

if (args.Contains("--live"))
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Run live checks on Windows.");
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
    var snapshot = await new WindowsNetworkReader().ReadAsync(deadline.Token);
    Check(snapshot.Tcp.Rows.Length <= WindowsNetworkReader.EndpointLimit &&
          snapshot.Udp.Rows.Length <= WindowsNetworkReader.EndpointLimit, "Live endpoint bounds");
    Check(snapshot.Tcp.Rows.All(r => r.Protocol == "TCP") &&
          snapshot.Udp.Rows.All(r => r.Protocol == "UDP" && r.RemoteAddress is null && r.RemotePort is null),
        "Live protocol layout");
    Check(snapshot.Adapters.Count <= 64 &&
          snapshot.Adapters.All(a => (a.BytesReceived is null or >= 0) && (a.BytesSent is null or >= 0)),
        "Adapter counter bounds");
    Console.WriteLine($"TCP available: {snapshot.Tcp.Available}; rows: {snapshot.Tcp.Rows.Length}; limited: {snapshot.Tcp.Truncated}");
    Console.WriteLine($"UDP available: {snapshot.Udp.Available}; rows: {snapshot.Udp.Rows.Length}; limited: {snapshot.Udp.Truncated}");
    Console.WriteLine($"Adapters available: {snapshot.AdaptersAvailable}; rows: {snapshot.Adapters.Count}");
    if (!snapshot.Tcp.Available) Console.WriteLine("TCP: " + snapshot.Tcp.Note);
    if (!snapshot.Udp.Available) Console.WriteLine("UDP: " + snapshot.Udp.Note);
    if (!snapshot.AdaptersAvailable) Console.WriteLine("Adapters: " + snapshot.AdapterNote);
    if (!snapshot.Tcp.Available || !snapshot.Udp.Available || !snapshot.AdaptersAvailable)
    {
        Console.WriteLine("Live integration is partial/unavailable. This is not an all-provider pass; review access and provider availability.");
        return 2;
    }
    Console.WriteLine("All three live metadata providers returned available results.");
}
return 0;
