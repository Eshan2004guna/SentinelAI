using SentinelAI.Core;
using SentinelAI.Infrastructure;

int passed = 0;
void Check(bool condition, string label)
{
    if (!condition) throw new InvalidOperationException("FAIL: " + label);
    passed++;
    Console.WriteLine("PASS: " + label);
}

var state = new MonitoringSession();
Check(state.CanSample && !state.BackgroundAllowed && state.Interval.TotalSeconds == 3, "Default foreground-only monitoring");
state.SetMinimized(true);
Check(!state.CanSample && !state.BackgroundActive, "Minimizing without consent pauses collection");
state.SetMinimized(false);
Check(state.CanSample, "Restore releases visibility pause");
state.SetIntent(MonitoringIntent.Paused);
state.SetMinimized(true);
state.SetMinimized(false);
Check(!state.CanSample, "Restore does not override explicit pause");
state.SetBackgroundAllowed(true);
Check(!state.CanSample, "Consent does not override explicit pause");
state.SetIntent(MonitoringIntent.Running);
state.SetMinimized(true);
Check(state.CanSample && state.BackgroundActive && state.Interval.TotalSeconds == 10, "Opt-in uses lower-frequency background monitoring");
state.SetBackgroundAllowed(false);
Check(!state.CanSample && !state.BackgroundActive, "Revocation while minimized stops sampling");
state.SetBackgroundAllowed(true);
state.SetIntent(MonitoringIntent.Stopped);
state.SetMinimized(false);
Check(!state.CanSample && state.Intent == MonitoringIntent.Stopped, "Restore does not restart stopped monitoring");
state.SetBackgroundAllowed(false);
state.SetMinimized(true);
state.SetBackgroundAllowed(true);
Check(!state.CanSample, "Permission changes do not restart stopped monitoring");
state.SetIntent(MonitoringIntent.Running);
Check(state.BackgroundActive, "Explicit restart with valid session consent");
state.SetMinimized(false);
Check(state.CanSample && !state.BackgroundActive && state.Interval.TotalSeconds == 3, "Foreground interval restored");
Check(!new MonitoringSession().BackgroundAllowed, "New session never inherits consent");

var tracker = new ResourceNoticeTracker();
var t = DateTimeOffset.UnixEpoch.AddDays(1);
for (int i = 0; i < 4; i++)
    Check(tracker.Observe(t.AddSeconds(i * 10), 99, null, 10).Count == 0, $"No premature notice ({i + 1}/5)");
Check(tracker.Observe(t.AddSeconds(40), 91, null, 10).SequenceEqual(new[] { "CPU" }), "Five high CPU samples produce a resource-only notice");
Check(tracker.Observe(t.AddSeconds(50), 100, null, 10).Count == 0, "No repeat within an ongoing high episode");
tracker.Observe(t.AddSeconds(60), 10, null, null);
for (int i = 7; i < 12; i++)
    Check(tracker.Observe(t.AddSeconds(i * 10), 98, null, null).Count == 0, "Cooldown suppresses repeated CPU notice after recovery");
tracker.ResetContinuity();
for (int i = 0; i < 4; i++)
    Check(tracker.Observe(t.AddSeconds(120 + i * 10), 98, 95, null).Count == 0, "Fresh continuity required after reset");
Check(tracker.Observe(t.AddSeconds(160), 98, 95, null).SequenceEqual(new[] { "Physical RAM" }), "Distinct metric can notify despite CPU cooldown");

tracker = new ResourceNoticeTracker();
for (int i = 0; i < 4; i++)
    tracker.Observe(t.AddSeconds(i * 10), 100, 100, 100);
Check(tracker.Observe(t.AddSeconds(40), null, double.NaN, 101).Count == 0, "Unknown and impossible readings reset continuity");
Check(tracker.Observe(t.AddSeconds(50), 100, 100, 100).Count == 0, "Missing data cannot complete a streak");
Check(tracker.Observe(t.AddSeconds(120), 100, 100, 100).Count == 0, "Large sample gaps reset continuity");
for (int i = 1; i <= 5; i++)
    Check(tracker.Observe(t.AddSeconds(120).AddMilliseconds(i * 100), 100, 100, 100).Count == 0, "Rapid duplicate-like readings do not count");
for (int i = 1; i < 4; i++)
    Check(tracker.Observe(t.AddSeconds(120 + i * 10), 100, 100, 100).Count == 0, "No notice before five spaced samples");
Check(tracker.Observe(t.AddSeconds(160), 100, 100, 100).Count == 3, "All three valid sustained resources independently reported");
tracker.Observe(t.AddSeconds(170), 0, 0, 0);
tracker.ResetContinuity();
for (int i = 0; i < 4; i++)
    tracker.Observe(t.AddMinutes(12).AddSeconds(i * 10), 90, 89, 90);
Check(tracker.Observe(t.AddMinutes(12).AddSeconds(40), 90, 89, 90).SequenceEqual(new[] {"CPU", "System drive"}), "Notice eligible after recovery and cooldown");

var role = WindowsPermissionReader.ReadCurrentRole();
Check(Enum.IsDefined(role), "Permission query reports explicit known state without elevation");
Console.WriteLine("Current administrator role context: " + role);
Console.WriteLine($"All {passed} background smoke checks passed. No system settings, services or startup entries were changed.");
