using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace SentinelAI.Core;

public sealed record StartupEntry(string Category, string Name, string Location,
    string State, string? Target, string Context)
{
    public bool CanInspect => Target is not null;
}

public sealed record StartupSource(string Name, string Category, bool Available, bool Truncated,
    int Skipped, IReadOnlyList<StartupEntry> Rows, string? Note = null);

public sealed record StartupSnapshot(DateTimeOffset CapturedAt, IReadOnlyList<StartupSource> Sources)
{
    public IEnumerable<StartupEntry> Entries => Sources.SelectMany(s => s.Rows);
}

public sealed record StartupExecutableReading(string? Path, long? Bytes, string? Sha256,
    AuthenticodeReading? Signature, string Note);

// Never resolve a command through PATH, launch an interpreter, expand arbitrary environment variables,
// follow a shortcut, or guess an executable in an ambiguous command line.
public static class StartupTarget
{
    public static string? FromCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 4096) return null;
        string text = command.Trim();
        if (text.StartsWith('"'))
        {
            int end = text.IndexOf('"', 1);
            if (end < 0 || (end + 1 < text.Length && !char.IsWhiteSpace(text[end + 1]))) return null;
            return FromPath(text.Substring(1, end - 1));
        }
        int stop = 0;
        while (stop < text.Length && !char.IsWhiteSpace(text[stop])) stop++;
        return FromPath(text[..stop]);
    }

    public static string? FromPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 1024) return null;
        string path = value.Trim();
        if (path.Length >= 2 && path[0] == '"' && path[^1] == '"') path = path[1..^1];
        if (path.Length < 7 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
            !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        string tail = path[3..];
        if (tail.Any(c => char.IsControl(c) || "<>:\"|?*%/".Contains(c))) return null;
        foreach (string part in tail.Split('\\'))
        {
            if (part.Length == 0 || part.EndsWith(' ') || part.EndsWith('.') ||
                part is "." or "..") return null;
            string stem = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) &&
                 "123456789¹²³".Contains(stem[3]))) return null;
        }
        return path;
    }
}

// Transient provider DTOs. Command arguments are never copied into inventory entries.
public sealed record StartupProviderRow
{
    public string? Name { get; init; }
    public string? Location { get; init; }
    public string? State { get; init; }
    public string? RawTarget { get; init; }
    public string? Context { get; init; }
}

public sealed record StartupProviderQuery
{
    [JsonRequired] public bool Available { get; init; }
    public bool Truncated { get; init; }
    [JsonRequired] public StartupProviderRow[] Rows { get; init; } = Array.Empty<StartupProviderRow>();
    public string? Note { get; init; }
}

public sealed record StartupProviderPayload
{
    public int SchemaVersion { get; init; }
    [JsonRequired] public StartupProviderQuery Tasks { get; init; } = new();
    [JsonRequired] public StartupProviderQuery Services { get; init; } = new();
}
