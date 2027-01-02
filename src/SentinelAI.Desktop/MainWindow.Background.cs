using System;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using SentinelAI.Core;
using SentinelAI.Infrastructure;
using Forms = System.Windows.Forms;

namespace SentinelAI.Desktop;

public partial class MainWindow
{
    private readonly MonitoringSession _monitorSession = new();
    private readonly ResourceNoticeTracker _resourceNotices = new();
    private Forms.NotifyIcon? _trayIcon;
    private Forms.ContextMenuStrip? _trayMenu;
    private Forms.ToolStripMenuItem? _trayToggle;
    private Forms.ToolStripMenuItem? _trayStop;
    private bool _hiddenForTray;
    private bool _monitoringReady;
    private bool _lastBackgroundActive;

    private void RefreshPermission_Click(object sender, RoutedEventArgs e) => RefreshPermissionStatus();

    private void RefreshPermissionStatus()
    {
        PermissionRoleText.Text = WindowsPermissionReader.ReadCurrentRole() switch
        {
            AdministrativeRole.AvailableInCurrentToken => "Administrator role available in current token",
            AdministrativeRole.NotAvailableInCurrentToken => "Administrator role not available in current token",
            _ => "Current role unavailable"
        };
    }

    private async void BackgroundWindowStateChanged(object? sender, EventArgs e) =>
        await SynchronizeMonitoringAsync();

    private async Task SynchronizeMonitoringAsync()
    {
        if (_closed) return;
        bool wasPaused = _paused;
        _monitorSession.SetMinimized(_hiddenForTray || WindowState == WindowState.Minimized);
        _paused = !_monitorSession.CanSample;
        bool modeChanged = _lastBackgroundActive != _monitorSession.BackgroundActive;
        _lastBackgroundActive = _monitorSession.BackgroundActive;
        _timer.Interval = _monitorSession.Interval;
        if (wasPaused != _paused || modeChanged)
        {
            _generation++;
            _resourceNotices.ResetContinuity();
            _resetBaselines = true;
        }

        if (_paused)
        {
            _timer.Stop();
            string status = _monitorSession.Intent switch
            {
                MonitoringIntent.Stopped => "Monitoring stopped · start explicitly to collect again",
                MonitoringIntent.Paused => "Monitoring paused · last values may be stale",
                _ => "Paused while minimized · restore the window to resume"
            };
            MonitoringStatus.Text = status;
            OverviewLive.Text = status;
        }
        else
        {
            if (wasPaused || modeChanged)
            {
                _assessmentHealth = null;
                ClearResourceCharts();
                MonitoringStatus.Text = "Waiting for a fresh sample…";
                OverviewLive.Text = "Waiting for fresh system measurements…";
            }
            if (_monitoringReady && !_timer.IsEnabled) _timer.Start();
        }

        UpdateBackgroundControls();
        if (_monitoringReady && !_paused && (wasPaused || modeChanged || _assessmentHealth is null))
            await SampleAsync();
    }

    private void ClearResourceCharts()
    {
        _cpuHistory.Clear();
        _memoryHistory.Clear();
        DrawChart(CpuChart, _cpuHistory, Brushes.MediumAquamarine);
        DrawChart(MemoryChart, _memoryHistory, Brushes.LightSkyBlue);
    }

    private async Task StopMonitoringAsync()
    {
        _monitorSession.SetIntent(MonitoringIntent.Stopped);
        _assessmentHealth = null;
        ClearResourceCharts();
        CpuValue.Text = MemoryValue.Text = UptimeValue.Text = "—";
        MemoryDetail.Text = HealthDisk.Text = "Monitoring stopped";
        DiskUsage.Visibility = Visibility.Collapsed;
        ProcessGrid.ItemsSource = null;
        ProcessCountText.Text = "No active sample";
        HealthTimestamp.Text = "No active sample";
        ResourceNotice.Text = "Monitoring is stopped.";
        await SynchronizeMonitoringAsync();
    }

    private async void StopMonitoring_Click(object sender, RoutedEventArgs e) => await StopMonitoringAsync();

    private void UpdateBackgroundControls()
    {
        if (_closed || BackgroundStatus is null) return;
        bool trayEnabled = _monitorSession.BackgroundAllowed;
        string toggle = _monitorSession.Intent switch
        {
            MonitoringIntent.Stopped => "Start monitoring",
            MonitoringIntent.Paused => "Resume monitoring",
            _ => "Pause monitoring"
        };
        PauseButton.Content = toggle;
        SettingsPauseButton.Content = toggle;
        RefreshButton.IsEnabled = !_paused;
        StopMonitoringButton.IsEnabled = _monitorSession.Intent != MonitoringIntent.Stopped;
        BackgroundStatus.Text = _monitorSession.Intent switch
        {
            MonitoringIntent.Stopped => "Stopped",
            MonitoringIntent.Paused => "Paused by you",
            _ when _monitorSession.BackgroundActive => "Background monitoring",
            _ when _paused => "Paused while minimized",
            _ => "Foreground monitoring"
        };
        SidebarMonitoring.Text = BackgroundStatus.Text;
        BackgroundDetail.Text = _paused
            ? "No new periodic measurements are requested."
            : $"Local resource and process measurements every ~{_monitorSession.Interval.TotalSeconds:0} seconds.";
        TrayConsentButton.Content = trayEnabled ? "Disable session tray" : "Enable session tray";
        MinimizeToTrayButton.IsEnabled = trayEnabled;
        ResourceAlertsBox.IsEnabled = trayEnabled;
        if (_trayIcon is not null)
            _trayIcon.Text = "SentinelAI - " + BackgroundStatus.Text;
        if (_trayToggle is not null) _trayToggle.Text = toggle;
        if (_trayStop is not null) _trayStop.Enabled = StopMonitoringButton.IsEnabled;
    }

    private async void TrayConsent_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        if (_monitorSession.BackgroundAllowed)
        {
            _monitorSession.SetBackgroundAllowed(false);
            ResourceAlertsBox.IsChecked = false;
            DisposeTray();
            await SynchronizeMonitoringAsync();
            return;
        }

        if (MessageBox.Show(this,
            "Allow SentinelAI to keep read-only resource and process monitoring running while minimized or hidden for this session?\n\nNo startup entry, service, elevation, file inventory or new cloud request is scheduled. Closing the window or choosing Exit stops the app.",
            "Enable session tray", MessageBoxButton.YesNo, MessageBoxImage.Question,
            MessageBoxResult.No) != MessageBoxResult.Yes) return;

        try
        {
            CreateTray();
            _monitorSession.SetBackgroundAllowed(true);
        }
        catch (Exception ex)
        {
            DisposeTray();
            _monitorSession.SetBackgroundAllowed(false);
            BackgroundNotice.Text = $"Tray unavailable ({ex.GetType().Name}). Use foreground monitoring.";
        }
        await SynchronizeMonitoringAsync();
    }

    private bool ManualOperationInProgress => _scanCancellation is not null ||
        _defenderCancellation is not null || _explorerCancellation is not null ||
        _networkCancellation is not null || _startupCancellation is not null ||
        _assistantCancellation is not null || _historyBusy;

    private async void MinimizeToTray_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || !_monitorSession.BackgroundAllowed || _trayIcon is null) return;
        if (ManualOperationInProgress)
        {
            MessageBox.Show(this, "Finish the active manual operation before hiding the window.", "Session tray");
            return;
        }
        _hiddenForTray = true;
        Hide();
        await SynchronizeMonitoringAsync();
    }

    private void CreateTray()
    {
        if (_trayIcon is not null) return;
        _trayMenu = new Forms.ContextMenuStrip();
        _trayMenu.Items.Add("Open SentinelAI", null, (_, _) => QueueTrayAction(RestoreFromTray));
        _trayToggle = new Forms.ToolStripMenuItem("Pause monitoring");
        _trayToggle.Click += (_, _) => QueueTrayAction(async () =>
        {
            _monitorSession.SetIntent(_monitorSession.Intent == MonitoringIntent.Running
                ? MonitoringIntent.Paused : MonitoringIntent.Running);
            await SynchronizeMonitoringAsync();
        });
        _trayMenu.Items.Add(_trayToggle);
        _trayStop = new Forms.ToolStripMenuItem("Stop monitoring");
        _trayStop.Click += (_, _) => QueueTrayAction(async () => await StopMonitoringAsync());
        _trayMenu.Items.Add(_trayStop);
        _trayMenu.Items.Add(new Forms.ToolStripSeparator());
        _trayMenu.Items.Add("Exit SentinelAI", null, (_, _) => QueueTrayAction(Close));
        _trayIcon = new Forms.NotifyIcon
        {
            Icon = System.Drawing.SystemIcons.Application,
            Text = "SentinelAI - local monitoring",
            ContextMenuStrip = _trayMenu
        };
        _trayIcon.DoubleClick += (_, _) => QueueTrayAction(RestoreFromTray);
        _trayIcon.Visible = true;
    }

    private void QueueTrayAction(Action action)
    {
        if (_closed || Dispatcher.HasShutdownStarted) return;
        Dispatcher.BeginInvoke(new Action(() => { if (!_closed) action(); }));
    }

    private async void RestoreFromTray()
    {
        if (_closed) return;
        _hiddenForTray = false;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        await SynchronizeMonitoringAsync();
    }

    private void DisposeTray()
    {
        var icon = _trayIcon;
        var menu = _trayMenu;
        _trayIcon = null;
        _trayMenu = null;
        _trayToggle = null;
        _trayStop = null;
        // Cleanup is independent of monitor shutdown, even if the shell is unavailable.
        if (icon is not null)
        {
            try { icon.Visible = false; }
            catch (Exception ex) when (ex is SystemException) { }
            try { icon.Dispose(); }
            catch (Exception ex) when (ex is SystemException) { }
        }
        try { menu?.Dispose(); }
        catch (Exception ex) when (ex is SystemException) { }
    }

    private void ResourceAlerts_Changed(object sender, RoutedEventArgs e)
    {
        _resourceNotices.ResetContinuity();
    }

    private void ObserveResourceNotices(MonitoringSnapshot sample)
    {
        if (!_monitorSession.BackgroundActive || _trayIcon is null || ResourceAlertsBox.IsChecked != true) return;
        var notices = _resourceNotices.Observe(sample.CapturedAt, sample.CpuPercent,
            sample.MemoryUsedPercent, sample.DiskUsedPercent);
        if (notices.Count == 0) return;
        string description = $"{string.Join(", ", notices)} at or above 90% for five consecutive readings. Resource usage is not a malware verdict.";
        BackgroundNotice.Text = $"{sample.CapturedAt.LocalDateTime:g} · {description}";
        try
        {
            _trayIcon.ShowBalloonTip(5000, "SentinelAI - resource notice", description, Forms.ToolTipIcon.Info);
        }
        catch (Exception ex)
        {
            BackgroundNotice.Text += $" Windows notification unavailable ({ex.GetType().Name}).";
        }
    }
}
