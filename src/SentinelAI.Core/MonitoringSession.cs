using System;
using System.Collections.Generic;

namespace SentinelAI.Core;

public enum MonitoringIntent { Running, Paused, Stopped }

/// <summary>Session-only user intent. Window visibility never restarts an explicitly stopped monitor.</summary>
public sealed class MonitoringSession
{
    public MonitoringIntent Intent { get; private set; } = MonitoringIntent.Running;
    public bool BackgroundAllowed { get; private set; }
    public bool Minimized { get; private set; }
    public bool CanSample => Intent == MonitoringIntent.Running && (!Minimized || BackgroundAllowed);
    public bool BackgroundActive => CanSample && Minimized;
    public TimeSpan Interval => TimeSpan.FromSeconds(BackgroundActive ? 10 : 3);

    public void SetIntent(MonitoringIntent intent)
    {
        if (!Enum.IsDefined(intent)) throw new ArgumentOutOfRangeException(nameof(intent));
        Intent = intent;
    }

    public void SetBackgroundAllowed(bool allowed) => BackgroundAllowed = allowed;
    public void SetMinimized(bool minimized) => Minimized = minimized;
}

public enum AdministrativeRole { Unavailable, NotAvailableInCurrentToken, AvailableInCurrentToken }

/// <summary>Resource observations only. Never a threat or malware classification.</summary>
public sealed class ResourceNoticeTracker
{
    public const int RequiredSamples = 5;
    public const double Threshold = 90;
    private static readonly TimeSpan MinimumGap = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan MaximumGap = TimeSpan.FromSeconds(35);
    private static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);
    private readonly int[] _streaks = new int[3];
    private readonly DateTimeOffset?[] _lastNotice = new DateTimeOffset?[3];
    private readonly bool[] _reportedEpisode = new bool[3];
    private DateTimeOffset? _lastSample;

    // Preserve the notification rate limit across interruptions; forget continuity.
    public void ResetContinuity()
    {
        Array.Clear(_streaks);
        Array.Clear(_reportedEpisode);
        _lastSample = null;
    }

    public IReadOnlyList<string> Observe(DateTimeOffset at, double? cpu, double? memory, double? disk)
    {
        if (_lastSample is DateTimeOffset previous)
        {
            var gap = at - previous;
            if (gap < TimeSpan.Zero || gap > MaximumGap) ResetContinuity();
            else if (gap < MinimumGap) return Array.Empty<string>();
        }
        _lastSample = at;
        var values = new[] { cpu, memory, disk };
        var labels = new[] { "CPU", "Physical RAM", "System drive" };
        var notices = new List<string>(3);
        for (int i = 0; i < values.Length; i++)
        {
            double? value = values[i];
            if (value is not (>= Threshold and <= 100))
            {
                _streaks[i] = 0;
                _reportedEpisode[i] = false;
                continue;
            }
            _streaks[i] = Math.Min(RequiredSamples, _streaks[i] + 1);
            if (_streaks[i] < RequiredSamples || _reportedEpisode[i]) continue;
            if (_lastNotice[i] is DateTimeOffset last && at - last < Cooldown) continue;
            _lastNotice[i] = at;
            _reportedEpisode[i] = true;
            notices.Add(labels[i]);
        }
        return notices;
    }
}
