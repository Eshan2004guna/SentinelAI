using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using FilePath = System.IO.Path;
using Microsoft.Win32;
using SentinelAI.Security;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using SentinelAI.Core;
using SentinelAI.Infrastructure;

namespace SentinelAI.Desktop;

public partial class MainWindow : Window
{
    private const int HistoryLimit = 30;
    private readonly FileInventoryScanner _fileScanner = new();
    private readonly List<ScanHistoryRow> _scanHistory = new();
    private CancellationTokenSource? _scanCancellation;
    private long _scanGeneration;
    private readonly WindowsSystemMonitor _monitor = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly CancellationTokenSource _shutdown = new();
    private readonly List<double?> _cpuHistory = new();
    private readonly List<double?> _memoryHistory = new();
    private bool _sampling;
    private bool _paused;
    private bool _closed;
    private bool _resetBaselines = true;
    private long _generation;

    public MainWindow()
    {
        InitializeComponent();
        SelectPage("Overview");
        RefreshIdentity();
        _timer.Tick += Timer_Tick;
        Loaded += Window_Loaded;
        Closed += Window_Closed;
        DrawChart(CpuChart, _cpuHistory, Brushes.MediumAquamarine);
        DrawChart(MemoryChart, _memoryHistory, Brushes.LightSkyBlue);
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        Loaded -= Window_Loaded;
        _timer.Start();
        await SampleAsync();
    }

    private void Window_Closed(object? sender, EventArgs e)
    {
        _closed = true;
        _timer.Stop();
        _timer.Tick -= Timer_Tick;
        _shutdown.Cancel();
        _scanCancellation?.Cancel();
        if (!_sampling) _shutdown.Dispose();
    }

    private async void Timer_Tick(object? sender, EventArgs e) => await SampleAsync();

    private void Navigate_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string page })
            SelectPage(page);
    }

    private void OpenScan_Click(object sender, RoutedEventArgs e) => SelectPage("Scan center");
    private void OpenHealth_Click(object sender, RoutedEventArgs e) => SelectPage("Device health");
    private async void Refresh_Click(object sender, RoutedEventArgs e) => await SampleAsync();

    private async void ToggleMonitoring_Click(object sender, RoutedEventArgs e)
    {
        _generation++;
        _paused = !_paused;
        PauseButton.Content = _paused ? "Resume" : "Pause";
        RefreshButton.IsEnabled = !_paused;
        if (_paused)
        {
            _timer.Stop();
            MonitoringStatus.Text = "Paused · showing last available sample";
            OverviewLive.Text = "System monitoring paused. Open device health to resume.";
            return;
        }

        _resetBaselines = true;
        _cpuHistory.Clear();
        _memoryHistory.Clear();
        DrawChart(CpuChart, _cpuHistory, Brushes.MediumAquamarine);
        DrawChart(MemoryChart, _memoryHistory, Brushes.LightSkyBlue);
        MonitoringStatus.Text = "Resuming · waiting for measurements";
        OverviewLive.Text = "Waiting for resumed system measurements…";
        _timer.Start();
        await SampleAsync();
    }

    private void SelectPage(string page)
    {
        var (target, subtitle) = page switch
        {
            "Scan center" => (ScanPage, "Fingerprint approved local files and inspect inventory observations."),
            "Threat center" => (ThreatPage, "Review verified security findings when available."),
            "Device health" => (HealthPage, "Monitor local system performance and running processes."),
            "AI assistant" => (AssistantPage, "Understand evidence and remediation guidance."),
            "Settings" => (SettingsPage, "Review application privacy, permissions and version."),
            _ => (OverviewPage, "Review the device and available security features.")
        };
        foreach (var pane in new[] { OverviewPage, ScanPage, ThreatPage, HealthPage, AssistantPage, SettingsPage })
            pane.Visibility = ReferenceEquals(pane, target) ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = page;
        PageSubtitle.Text = subtitle;
        foreach (var child in NavigationRail.Children)
        {
            if (child is not Button nav) continue;
            bool isSelected = string.Equals(nav.Tag as string, page, StringComparison.Ordinal);
            nav.Background = isSelected ? new SolidColorBrush(Color.FromRgb(32, 64, 58)) : Brushes.Transparent;
            nav.Foreground = isSelected ? (Brush)FindResource("Accent") : (Brush)FindResource("TextSecondary");
        }
        ContentScroll.ScrollToTop();
    }

    private void RefreshIdentity()
    {
        string architecture = RuntimeInformation.OSArchitecture.ToString();
        string os = Environment.OSVersion.VersionString;
        OverviewDevice.Text = Environment.MachineName;
        OverviewPlatform.Text = $"{os} · {architecture} · {Environment.ProcessorCount} logical processors";
        HealthOs.Text = $"{os} · {architecture}";
        HealthCpu.Text = $"{Environment.ProcessorCount} logical processors available to this app";
    }

    private async void QuickScan_Click(object sender, RoutedEventArgs e)
    {
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            FilePath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
        }.Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
         .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (roots.Length == 0)
        {
            MessageBox.Show(this, "No default Desktop or Downloads folder was found. Use Custom scan.",
                "Quick scan", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        await ConfirmAndScanAsync(FileScanMode.Quick, roots);
    }

    private async void DriveScan_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFolderDialog { Title = "Choose a folder on the local drive to assess" };
        if (picker.ShowDialog(this) != true) return;
        string? root = FilePath.GetPathRoot(picker.FolderName);
        if (string.IsNullOrWhiteSpace(root))
        {
            MessageBox.Show(this, "No local drive root could be determined.", "Drive scan");
            return;
        }
        await ConfirmAndScanAsync(FileScanMode.Drive, new[] { root });
    }

    private async void FolderScan_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFolderDialog { Title = "Choose one local folder to inventory" };
        if (picker.ShowDialog(this) == true)
            await ConfirmAndScanAsync(FileScanMode.Custom, new[] { picker.FolderName });
    }

    private async void FileScan_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFileDialog { Title = "Choose one local file to fingerprint", Multiselect = false, Filter = "All files|*.*" };
        if (picker.ShowDialog(this) == true)
            await ConfirmAndScanAsync(FileScanMode.Custom, new[] { picker.FileName });
    }

    private async Task ConfirmAndScanAsync(FileScanMode mode, string[] roots)
    {
        if (_closed || _scanCancellation is not null) return;
        var limits = ScanLimits.ForMode(mode);
        string scope = string.Join(Environment.NewLine, roots);
        string message = $"Read-only inventory scope:{Environment.NewLine}{scope}{Environment.NewLine}{Environment.NewLine}"
            + $"Maximum {limits.MaxFiles:N0} files, {limits.MaxDirectories:N0} folders, "
            + $"{limits.MaxFileBytes / 1048576:N0} MiB per file and {limits.MaxTotalBytes / 1048576:N0} MiB total read. "
            + "Only local fixed/removable drives are eligible. Reparse points, offline entries and files outside the budgets are skipped. "
            + "No malware verdict, upload or file changes. Continue?";
        if (MessageBox.Show(this, message, "Approve file inventory", MessageBoxButton.YesNo,
                MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;

        var cancellation = new CancellationTokenSource();
        _scanCancellation = cancellation;
        long generation = ++_scanGeneration;
        SetScanControls(true);
        ScanStatus.Text = "Inventory running";
        ScanScope.Text = scope;
        ScanCounters.Text = "Starting measurements…";
        ScanOutcomeNote.Text = "No known total file count; the progress animation indicates activity, not completion percentage.";
        ScanProgressBar.Visibility = Visibility.Visible;
        ScanProgressBar.IsIndeterminate = true;
        ScanResultGrid.ItemsSource = null;
        ScanResultsCaption.Text = "Collecting observations; results are available after the inventory stops.";
        SelectedFileDetails.Text = "Observations will appear once the inventory stops.";
        FileInventoryStatus.Text = "Inventory running";
        FileInventoryDetail.Text = "Reading approved scope.";
        var progress = new Progress<FileScanProgress>(p =>
        {
            if (!_closed && _scanCancellation is not null && generation == _scanGeneration)
                ScanCounters.Text = FormatScanCounters(p);
        });

        try
        {
            var report = await Task.Run(() => _fileScanner.Scan(roots, mode, limits, progress, cancellation.Token));
            if (!_closed)
                RenderScanReport(report);
        }
        catch (Exception ex)
        {
            if (!_closed)
            {
                ScanStatus.Text = "Inventory failed";
                ScanOutcomeNote.Text = $"Unable to complete inventory ({ex.GetType().Name}). No security verdict was produced.";
                FileInventoryStatus.Text = "Inventory failed";
                FileInventoryDetail.Text = "Review the scan center.";
            }
        }
        finally
        {
            _scanCancellation = null;
            cancellation.Dispose();
            if (!_closed)
            {
                SetScanControls(false);
                ScanProgressBar.IsIndeterminate = false;
                ScanProgressBar.Visibility = Visibility.Collapsed;
            }
        }
    }

    private void CancelScan_Click(object sender, RoutedEventArgs e)
    {
        _scanCancellation?.Cancel();
        CancelScanButton.IsEnabled = false;
        ScanStatus.Text = "Stopping after current read…";
    }

    private void SetScanControls(bool running)
    {
        QuickScanButton.IsEnabled = !running;
        DriveScanButton.IsEnabled = !running;
        FileScanButton.IsEnabled = !running;
        FolderScanButton.IsEnabled = !running;
        CancelScanButton.IsEnabled = running;
    }

    private void RenderScanReport(FileScanReport report)
    {
        ScanStatus.Text = report.Outcome switch
        {
            FileScanOutcome.Cancelled => "Inventory cancelled · partial results",
            FileScanOutcome.Limited => "Inventory stopped at budget",
            _ => "Inventory ended"
        };
        ScanCounters.Text = FormatScanCounters(report.Progress);
        ScanOutcomeNote.Text = (report.LimitReason is null ? "" : report.LimitReason + " ")
            + "Skipped entries, errors and budget limits can leave coverage incomplete. Neither the presence nor absence of indicators is a malware verdict.";
        ScanResultsCaption.Text = $"Showing {report.Results.Count:N0} of {report.Progress.FilesHashed:N0} hashed observations (maximum 200; indicators prioritized).";
        ScanResultGrid.ItemsSource = report.Results.Select(o => new ScanResultRow(o)).ToArray();
        SelectedFileDetails.Text = "Select a result to inspect its full path, hash and indicators.";
        _scanHistory.Insert(0, new ScanHistoryRow(report.FinishedAt.LocalDateTime.ToString("g"),
            report.Mode.ToString(), report.Outcome.ToString(), report.Progress.FilesHashed, report.Progress.FilesWithIndicators));
        if (_scanHistory.Count > 20) _scanHistory.RemoveAt(20);
        ScanHistoryGrid.ItemsSource = _scanHistory.ToArray();
        FileInventoryStatus.Text = report.Outcome == FileScanOutcome.Completed ? "Inventory ended" : "Partial inventory";
        FileInventoryDetail.Text = $"{report.Progress.FilesHashed:N0} files hashed · {report.Progress.FilesWithIndicators:N0} with indicators";
    }

    private void ScanResult_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SelectedFileDetails is null || ScanResultGrid.SelectedItem is not ScanResultRow row)
            return;
        var o = row.Observation;
        SelectedFileDetails.Text = $"{o.Path}{Environment.NewLine}SHA-256: {o.Sha256}{Environment.NewLine}"
            + $"Size: {o.SizeBytes:N0} bytes · Last modified UTC: {o.LastWriteUtc:u}{Environment.NewLine}"
            + (o.Indicators.Count == 0 ? "No configured indicators observed (not a clean verdict)." :
                string.Join(Environment.NewLine, o.Indicators) + " — review only; not a malware verdict.");
    }

    private static string FormatScanCounters(FileScanProgress p) =>
        $"{p.FilesExamined:N0} examined · {p.FilesHashed:N0} hashed · {p.FilesWithIndicators:N0} with indicators"
        + $" · {p.SkippedEntries:N0} skipped entries · {p.Errors:N0} errors · {p.BytesRead / 1048576.0:F1} MiB read";

    public sealed record ScanResultRow(FileScanObservation Observation)
    {
        public string Name => FilePath.GetFileName(Observation.Path);
        public string Size => Observation.SizeBytes.ToString("N0");
        public string Indicator => Observation.Indicators.Count == 0 ? "None observed" : string.Join("; ", Observation.Indicators);
        public string HashPrefix => Observation.Sha256.Length >= 16 ? Observation.Sha256[..16] + "…" : Observation.Sha256;
    }

    public sealed record ScanHistoryRow(string Finished, string Mode, string Outcome, int Hashed, int Indicators);

    private async Task SampleAsync()
    {
        if (_closed || _paused || _sampling) return;
        _sampling = true;
        long generation = _generation;
        bool reset = _resetBaselines;
        _resetBaselines = false;
        try
        {
            var snapshot = await Task.Run(() => _monitor.Capture(reset, _shutdown.Token));
            if (!_closed && !_paused && generation == _generation)
                RenderSnapshot(snapshot);
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception ex)
        {
            _resetBaselines = true;
            if (!_closed && !_paused && generation == _generation)
            {
                MonitoringStatus.Text = $"Measurement unavailable ({ex.GetType().Name}); retrying. Last values may be stale.";
                OverviewLive.Text = "A monitoring sample was unavailable.";
            }
        }
        finally
        {
            _sampling = false;
            if (_closed) _shutdown.Dispose();
        }
    }

    private void RenderSnapshot(MonitoringSnapshot sample)
    {
        MonitoringStatus.Text = "Live · refreshes every 3 seconds";
        HealthTimestamp.Text = $"Last sample: {sample.CapturedAt.LocalDateTime:T}";
        CpuValue.Text = FormatPercent(sample.CpuPercent);
        MemoryValue.Text = FormatPercent(sample.MemoryUsedPercent);
        MemoryDetail.Text = sample.MemoryTotalBytes.HasValue && sample.MemoryAvailableBytes.HasValue
            ? $"{ToGiB(sample.MemoryTotalBytes.Value - Math.Min(sample.MemoryTotalBytes.Value, sample.MemoryAvailableBytes.Value)):F1} GiB used of {ToGiB(sample.MemoryTotalBytes.Value):F1} GiB"
            : "Memory measurement unavailable";

        OverviewLive.Text = $"Live CPU {FormatPercent(sample.CpuPercent)} · RAM {FormatPercent(sample.MemoryUsedPercent)} · Processes {sample.ProcessCount?.ToString() ?? "—"}";
        UptimeValue.Text = $"{(int)sample.Uptime.TotalDays}d {sample.Uptime.Hours:00}h {sample.Uptime.Minutes:00}m";

        if (sample.DiskTotalBytes.HasValue && sample.DiskFreeBytes.HasValue && sample.DiskUsedPercent.HasValue)
        {
            HealthDisk.Text = $"{sample.SystemDrive} · {ToGiB((ulong)Math.Max(0, sample.DiskFreeBytes.Value)):F1} GiB free of {ToGiB((ulong)Math.Max(0, sample.DiskTotalBytes.Value)):F1} GiB";
            DiskUsage.Value = sample.DiskUsedPercent.Value;
            DiskUsage.Visibility = Visibility.Visible;
        }
        else
        {
            HealthDisk.Text = "System drive measurement unavailable";
            DiskUsage.Visibility = Visibility.Collapsed;
        }

        AddSample(_cpuHistory, sample.CpuPercent);
        AddSample(_memoryHistory, sample.MemoryUsedPercent);
        DrawChart(CpuChart, _cpuHistory, Brushes.MediumAquamarine);
        DrawChart(MemoryChart, _memoryHistory, Brushes.LightSkyBlue);

        if (sample.ProcessCount.HasValue)
            ProcessCountText.Text = $"{sample.ProcessCount.Value} enumerated · {sample.Processes.Count} shown";
        else
            ProcessCountText.Text = "Process enumeration unavailable";

        ProcessGrid.ItemsSource = sample.Processes.Select(p => new ProcessDisplayRow(
            p.ProcessId, p.Name, FormatPercent(p.CpuPercent),
            p.WorkingSetBytes.HasValue ? $"{p.WorkingSetBytes.Value / 1048576.0:F1} MiB" : "—")).ToArray();

        var notices = new List<string>();
        if (sample.CpuPercent is >= 90) notices.Add("CPU utilization at or above 90%.");
        if (sample.MemoryUsedPercent is >= 90) notices.Add("Physical memory utilization at or above 90%.");
        if (sample.DiskUsedPercent is >= 90) notices.Add("System drive at or above 90% used.");
        if (!sample.CpuPercent.HasValue || !sample.MemoryUsedPercent.HasValue || !sample.DiskUsedPercent.HasValue)
            notices.Add("One or more measurements are pending or unavailable.");
        ResourceNotice.Text = notices.Count > 0 ? string.Join(" ", notices) : "No resource threshold exceeded in the latest sample.";
        ResourceNotice.Foreground = notices.Count > 0 ? Brushes.Wheat : (Brush)FindResource("TextSecondary");
    }

    private static void AddSample(List<double?> history, double? value)
    {
        history.Add(value);
        if (history.Count > HistoryLimit) history.RemoveAt(0);
    }

    private static void DrawChart(Canvas canvas, IReadOnlyList<double?> history, Brush color)
    {
        const double width = 300, height = 70;
        const double margin = 3;
        canvas.Children.Clear();
        var gridBrush = new SolidColorBrush(Color.FromRgb(45, 62, 76));
        for (int i = 0; i <= 2; i++)
        {
            double y = margin + (height - 2 * margin) * i / 2;
            canvas.Children.Add(new Line { X1 = 0, X2 = width, Y1 = y, Y2 = y, Stroke = gridBrush, StrokeThickness = 1 });
        }
        Point? previous = null;
        for (int i = 0; i < history.Count; i++)
        {
            if (history[i] is not double value) { previous = null; continue; }
            double x = margin + (width - 2 * margin) * (HistoryLimit - history.Count + i) / (HistoryLimit - 1.0);
            double y = margin + (height - 2 * margin) * (1 - Math.Clamp(value, 0, 100) / 100);
            if (previous.HasValue)
            {
                canvas.Children.Add(new Line
                {
                    X1 = previous.Value.X, Y1 = previous.Value.Y, X2 = x, Y2 = y,
                    Stroke = color, StrokeThickness = 2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round
                });
            }
            var dot = new Ellipse { Width = 3, Height = 3, Fill = color };
            Canvas.SetLeft(dot, x - 1.5); Canvas.SetTop(dot, y - 1.5);
            canvas.Children.Add(dot);
            previous = new Point(x, y);
        }
    }

    private static string FormatPercent(double? number) => number.HasValue ? $"{number.Value:F1}%" : "—";
    private static double ToGiB(ulong bytes) => bytes / 1073741824.0;
    public sealed record ProcessDisplayRow(int ProcessId, string Name, string Cpu, string Memory);
}
