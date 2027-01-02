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
    // Kept rooted until process exit so Setup can politely request that all
    // running SentinelAI windows (including tray-hidden ones) are closed.
    // This is a lifetime marker, not a single-instance lock.
    private static readonly Mutex InstallerLifetimeMarker =
        new(false, "SentinelAI.Desktop.Running.1D29193F-9A92-4CDD-9F13-BE67CB095230");

    private const int HistoryLimit = 30;
    private IReadOnlyList<HistoryEntry> _historyRecords = Array.Empty<HistoryEntry>();
    private int _historyInvalid;
    private bool _historyLoaded;
    private bool _historyBusy;
    private readonly RemediationSession _remediation = new();
    private readonly GroqAssistantClient _assistantClient = new();
    private readonly List<string> _assistantMessages = new();
    private CancellationTokenSource? _assistantCancellation;
    private AssistantRequest? _assistantPrepared;
    private DateTimeOffset _assistantPreparedAt;
    private string? _assistantPreparedQuestion;
    private string? _assistantFallback;
    private FileScanReport? _assessmentFile;
    private DefenderSnapshot? _assessmentDefender;
    private MonitoringSnapshot? _assessmentHealth;
    private SecurityAssessment? _assessment;
    private ReviewPriority? _assessmentFilter;
    private readonly FileInventoryScanner _fileScanner = new();
    private readonly WindowsDefenderReader _defenderReader = new();
    private readonly WindowsStartupReader _startupReader = new();
    private StartupSnapshot? _startupSnapshot;
    private CancellationTokenSource? _startupCancellation;
    private string _startupCategory = "All";
    private bool _startupUnresolvedOnly;
    private readonly WindowsNetworkReader _networkReader = new();
    private NetworkSnapshot? _networkSnapshot;
    private CancellationTokenSource? _networkCancellation;
    private string _networkProtocol = "All";
    private bool _networkWildcardsOnly;
    private readonly WindowsProcessExplorer _processExplorer = new();
    private ProcessExplorerSnapshot? _explorerSnapshot;
    private CancellationTokenSource? _explorerCancellation;
    private bool _noticeFilter;
    private CancellationTokenSource? _defenderCancellation;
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
        GC.KeepAlive(InstallerLifetimeMarker);
        InitializeComponent();
        SelectPage("Overview");
        RefreshIdentity();
        _timer.Tick += Timer_Tick;
        Loaded += Window_Loaded;
        StateChanged += BackgroundWindowStateChanged;
        RefreshPermissionStatus();
        UpdateBackgroundControls();
        Closed += Window_Closed;
        DrawChart(CpuChart, _cpuHistory, Brushes.MediumAquamarine);
        DrawChart(MemoryChart, _memoryHistory, Brushes.LightSkyBlue);
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        Loaded -= Window_Loaded;
        _monitoringReady = true;
        await SynchronizeMonitoringAsync();
    }

    private void Window_Closed(object? sender, EventArgs e)
    {
        _closed = true;
        StateChanged -= BackgroundWindowStateChanged;
        DisposeTray();
        _timer.Stop();
        _timer.Tick -= Timer_Tick;
        _shutdown.Cancel();
        _scanCancellation?.Cancel();
        _defenderCancellation?.Cancel();
        _explorerCancellation?.Cancel();
        _networkCancellation?.Cancel();
        _startupCancellation?.Cancel();
        _assistantCancellation?.Cancel();
        _assistantClient.Dispose();
        AssistantApiKey.Clear();
        _assistantMessages.Clear();
        if (!_sampling) _shutdown.Dispose();
    }

    private async void Timer_Tick(object? sender, EventArgs e) => await SampleAsync();

    private void Navigate_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string page })
            SelectPage(page);
    }

    private void OpenScan_Click(object sender, RoutedEventArgs e) => SelectPage("Scan center");
    private void OpenThreat_Click(object sender, RoutedEventArgs e) => SelectPage("Threat center");
    private void OpenHealth_Click(object sender, RoutedEventArgs e) => SelectPage("Device health");
    private async void Refresh_Click(object sender, RoutedEventArgs e) => await SampleAsync();

    private async void ToggleMonitoring_Click(object sender, RoutedEventArgs e)
    {
        _monitorSession.SetIntent(_monitorSession.Intent == MonitoringIntent.Running
            ? MonitoringIntent.Paused : MonitoringIntent.Running);
        await SynchronizeMonitoringAsync();
    }

    private void SelectPage(string page)
    {
        var (target, subtitle) = page switch
        {
            "Scan center" => (ScanPage, "Fingerprint approved local files and inspect inventory observations."),
            "Threat center" => (ThreatPage, "Read Microsoft Defender protection status and recorded detections."),
            "Device health" => (HealthPage, "Monitor local system performance and running processes."),
            "Process explorer" => (ProcessExplorerPage, "Inspect running processes and their local executable files."),
            "Network monitor" => (NetworkPage, "Review local network endpoints and adapter counters."),
            "Startup review" => (StartupPage, "Review startup registrations, scheduled tasks and services."),
            "Security assessment" => (AssessmentPage, "Prioritize evidence and review assessment coverage."),
            "AI assistant" => (AssistantPage, "Understand evidence and remediation guidance."),
            "Guided remediation" => (RemediationPage, "Review manual checklists and compare follow-up observations."),
            "Reports and history" => (HistoryPage, "Save local security summaries, inspect history and export reports."),
            "Settings" => (SettingsPage, "Review application privacy, permissions and version."),
            _ => (OverviewPage, "Review the device and available security features.")
        };
        foreach (var pane in new[] { OverviewPage, ScanPage, ThreatPage, HealthPage, ProcessExplorerPage, NetworkPage, StartupPage, AssessmentPage, AssistantPage, RemediationPage, HistoryPage, SettingsPage })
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
        if (page == "Security assessment") RenderAssessment();
        if (page == "AI assistant") RefreshAssistantEvidence();
        if (page == "Guided remediation") RefreshRemediationQueue();
        if (page == "Reports and history") EnterHistoryPage();
        if (page == "Settings") RefreshPermissionStatus();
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
        _assessmentFile = null;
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
        _assessmentFile = report;
        if (HistoryPage.Visibility == Visibility.Visible) SetHistoryControls();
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

    private async void RefreshDefender_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _defenderCancellation is not null) return;

        var cancellation = new CancellationTokenSource();
        _defenderCancellation = cancellation;
        _assessmentDefender = null;
        RefreshDefenderButton.IsEnabled = false;
        DefenderReadState.Text = "Reading local Defender provider…";
        DefenderOverviewStatus.Text = "Checking…";
        DefenderOverviewDetail.Text = "Waiting for local provider response.";
        DefenderAntivirus.Text = DefenderRealtime.Text = DefenderSignatureState.Text = "Unknown";
        DefenderStatusInfo.Text = "Waiting for current protection status.";
        DefenderThreatGrid.ItemsSource = null;
        DefenderDetectionGrid.ItemsSource = null;
        DefenderThreatSummary.Text = DefenderDetectionSummary.Text = "Reading provider records…";
        DefenderRecordDetails.Text = "Waiting for provider data.";
        DefenderGuidance.Text = "Wait for the provider response; you can also review Windows Security directly.";
        try
        {
            var snapshot = await _defenderReader.ReadAsync(cancellation.Token);
            if (!_closed) RenderDefender(snapshot);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!_closed) RenderDefender(DefenderSnapshot.Unavailable($"Provider read unavailable ({ex.GetType().Name})."));
        }
        finally
        {
            _defenderCancellation = null;
            cancellation.Dispose();
            if (!_closed) RefreshDefenderButton.IsEnabled = true;
        }
    }

    private void OpenWindowsSecurity_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using var opened = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ms-settings:windowsdefender")
            {
                UseShellExecute = true
            });
        }
        catch (Exception)
        {
            MessageBox.Show(this, "Open Start, search for Windows Security, then select Virus & threat protection.",
                "Open Windows Security", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void RenderDefender(DefenderSnapshot snapshot)
    {
        _assessmentDefender = snapshot;
        var status = snapshot.StatusRead ? snapshot.Status : null;
        DefenderAntivirus.Text = EnabledLabel(status?.AntivirusEnabled);
        DefenderRealtime.Text = EnabledLabel(status?.RealTimeProtectionEnabled);
        DefenderSignatureState.Text = status?.AntivirusSignatureOutOfDate switch
        {
            true => "Out of date",
            false => "Not flagged stale",
            _ => "Unknown"
        };
        DefenderAntivirus.Foreground = StatusColor(status?.AntivirusEnabled);
        DefenderRealtime.Foreground = StatusColor(status?.RealTimeProtectionEnabled);
        DefenderSignatureState.Foreground = StatusColor(status?.AntivirusSignatureOutOfDate is bool stale ? !stale : null);
        if (status is not null)
        {
            DefenderStatusInfo.Text =
                $"Running mode: {Display(status.AMRunningMode)}  ·  Service: {EnabledLabel(status.AMServiceEnabled)}"
                + $"{Environment.NewLine}Behavior monitoring: {EnabledLabel(status.BehaviorMonitorEnabled)}"
                + $"{Environment.NewLine}Signature version: {Display(status.AntivirusSignatureVersion)}"
                + $"{Environment.NewLine}Signature update: {DisplayDate(status.AntivirusSignatureLastUpdated)}"
                + $"{Environment.NewLine}Engine version: {Display(status.AMEngineVersion)}"
                + $"{Environment.NewLine}Last quick scan ended: {DisplayDate(status.QuickScanEndTime)}"
                + $"{Environment.NewLine}Last full scan ended: {DisplayDate(status.FullScanEndTime)}";
            DefenderOverviewStatus.Text = "Status available";
            DefenderOverviewDetail.Text = $"Defender real-time: {EnabledLabel(status.RealTimeProtectionEnabled)}";
        }
        else
        {
            DefenderStatusInfo.Text = $"Protection status unavailable. {Display(snapshot.StatusError)}";
            DefenderOverviewStatus.Text = "Status unavailable";
            DefenderOverviewDetail.Text = "Check provider in Windows Security.";
        }

        var threats = snapshot.ThreatsRead ? snapshot.Threats : Array.Empty<DefenderThreatRecord>();
        var detections = snapshot.DetectionsRead ? snapshot.Detections : Array.Empty<DefenderDetectionRecord>();
        var nameById = threats.Where(t => !string.IsNullOrWhiteSpace(t.ThreatId))
            .GroupBy(t => t.ThreatId!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First().Name, StringComparer.Ordinal);
        string ThreatName(string? id) =>
            id is not null && nameById.TryGetValue(id, out string? name) && !string.IsNullOrWhiteSpace(name)
            ? name : $"Threat ID {Display(id)}";

        DefenderThreatGrid.ItemsSource = threats.Select(t => new DefenderThreatRow(t)).ToArray();
        DefenderDetectionGrid.ItemsSource = detections.Select(d => new DefenderDetectionRow(d, ThreatName(d.ThreatId))).ToArray();

        int reportedActive = threats.Count(t => t.IsActive == true);
        int unknownActive = threats.Count(t => !t.IsActive.HasValue);
        DefenderThreatSummary.Text = snapshot.ThreatsRead
            ? $"{threats.Length} provider records returned · {reportedActive} marked active · {unknownActive} unknown active status"
                + (snapshot.ThreatsTruncated ? " · Limited to first 100 returned records" : "")
            : $"Threat records unavailable. {Display(snapshot.ThreatsError)}";
        DefenderDetectionSummary.Text = snapshot.DetectionsRead
            ? $"{detections.Length} provider events returned"
                + (snapshot.DetectionsTruncated ? " · Limited to first 100 returned events" : "")
            : $"Detection history unavailable. {Display(snapshot.DetectionsError)}";
        DefenderRecordDetails.Text = "Select one of the returned provider records to inspect its details.";
        int successful = (snapshot.StatusRead ? 1 : 0) + (snapshot.ThreatsRead ? 1 : 0) + (snapshot.DetectionsRead ? 1 : 0);
        DefenderReadState.Text = $"{successful}/3 provider queries available · Read attempt {snapshot.ReadAt.LocalDateTime:g}";

        if (reportedActive > 0)
        {
            DefenderGuidance.Text = "Defender marks one or more returned records active. Open Windows Security > Virus & threat protection > Protection history, review the current provider status and follow its recommended action. Do not manually run or delete the affected resources.";
        }
        else if (status?.AntivirusSignatureOutOfDate == true)
        {
            DefenderGuidance.Text = "Defender reports stale security intelligence. Open Windows Security > Virus & threat protection > Protection updates to review available updates. Review scan options and Protection history there.";
        }
        else if (status?.RealTimeProtectionEnabled == false || status?.AntivirusEnabled == false)
        {
            DefenderGuidance.Text = "Defender reports antivirus or real-time protection disabled. Check Windows Security for the active security provider; another antivirus product or organizational policy may explain this. Do not disable existing protection.";
        }
        else if (successful < 3)
        {
            DefenderGuidance.Text = "One or more queries were unavailable. Review Windows Security directly; some records may require authorized access or depend on device policy. Do not interpret unavailable rows as no threats.";
        }
        else
        {
            DefenderGuidance.Text = "Review Virus & threat protection and Protection history in Windows Security. Run a provider scan there when appropriate; return here to refresh the provider records. Historical records are not a complete security assessment.";
        }
    }

    private void DefenderThreat_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DefenderRecordDetails is null || DefenderThreatGrid.SelectedItem is not DefenderThreatRow row) return;
        var t = row.Record;
        DefenderRecordDetails.Text = $"{Display(t.Name)}{Environment.NewLine}Threat ID: {Display(t.ThreatId)}"
            + $"{Environment.NewLine}Severity code: {Display(t.SeverityCode)} · Category code: {Display(t.CategoryCode)}"
            + $"{Environment.NewLine}Provider active: {YesNo(t.IsActive)} · Provider reports execution: {YesNo(t.DidThreatExecute)}"
            + $"{Environment.NewLine}Resources (up to five, each shortened if needed):{Environment.NewLine}{FormatResources(t.Resources)}";
    }

    private void DefenderDetection_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DefenderRecordDetails is null || DefenderDetectionGrid.SelectedItem is not DefenderDetectionRow row) return;
        var d = row.Record;
        DefenderRecordDetails.Text = $"{row.Name}{Environment.NewLine}Threat ID: {Display(d.ThreatId)} · Detection ID: {Display(d.DetectionId)}"
            + $"{Environment.NewLine}Initial detection: {DisplayDate(d.InitialDetectionTime)}"
            + $"{Environment.NewLine}Remediation time: {DisplayDate(d.RemediationTime)}"
            + $"{Environment.NewLine}Provider status code: {Display(d.StatusCode)} · Action success reported: {YesNo(d.ActionSuccess)}"
            + $"{Environment.NewLine}Provider error code: {Display(d.ErrorCode)}"
            + $"{Environment.NewLine}Resources (up to five, each shortened if needed):{Environment.NewLine}{FormatResources(d.Resources)}";
    }

    private Brush StatusColor(bool? value) => value switch
    {
        true => (Brush)FindResource("Accent"),
        false => Brushes.Wheat,
        _ => (Brush)FindResource("TextSecondary")
    };
    private static string EnabledLabel(bool? value) => value switch { true => "Enabled", false => "Disabled", _ => "Unknown" };
    private static string YesNo(bool? value) => value switch { true => "Yes", false => "No", _ => "Unknown" };
    private static string Display(string? value) => string.IsNullOrWhiteSpace(value) ? "Unavailable" : value;
    private static string DisplayDate(string? value) => DateTimeOffset.TryParse(value,
        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var date)
        ? date.LocalDateTime.ToString("g") : "Unavailable";
    private static string FormatResources(string[]? values) => values is { Length: > 0 }
        ? string.Join(Environment.NewLine, values.Take(5)) : "No resource strings returned.";

    public sealed record DefenderThreatRow(DefenderThreatRecord Record)
    {
        public string Name => Display(Record.Name);
        public string Id => Display(Record.ThreatId);
        public string Severity => Display(Record.SeverityCode);
        public string Active => YesNo(Record.IsActive);
    }

    public sealed record DefenderDetectionRow(DefenderDetectionRecord Record, string Name)
    {
        public string Time => DisplayDate(Record.InitialDetectionTime);
        public string Status => Display(Record.StatusCode);
        public string Action => YesNo(Record.ActionSuccess);
    }

    private async void RefreshExplorer_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _explorerCancellation is not null) return;
        var cancellation = new CancellationTokenSource();
        _explorerCancellation = cancellation;
        SetExplorerBusy(true);
        _explorerSnapshot = null;
        ExplorerStatus.Text = "Collecting process snapshot…";
        try
        {
            _explorerSnapshot = await Task.Run(() => _processExplorer.Capture(cancellation.Token));
            if (_closed) return;
            var snapshot = _explorerSnapshot;
            ExplorerTotal.Text = snapshot.EnumeratedCount.ToString("N0");
            ExplorerRows.Text = snapshot.Entries.Count.ToString("N0");
            ExplorerNotices.Text = snapshot.Entries.Count(p => p.HasResourceNotice).ToString("N0");
            ExplorerStatus.Text = $"Snapshot {snapshot.CapturedAt.LocalDateTime:T}"
                + (snapshot.Truncated ? " · Limited to first 1,000 enumerated processes" : "")
                + " · CPU requires previous matching sample";
            ExplorerInspectionDetails.Text = "Select a row to investigate its executable.";
            ApplyExplorerFilter();
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!_closed) ExplorerStatus.Text = $"Process snapshot unavailable ({ex.GetType().Name}); earlier rows may be stale.";
        }
        finally { EndExplorerOperation(cancellation); }
    }

    private void ProcessFilter_Changed(object sender, TextChangedEventArgs e) => ApplyExplorerFilter();

    private void ToggleNoticeFilter_Click(object sender, RoutedEventArgs e)
    {
        _noticeFilter = !_noticeFilter;
        ProcessNoticeFilter.Content = _noticeFilter ? "Show all processes" : "Show resource notices only";
        ApplyExplorerFilter();
    }

    private void ApplyExplorerFilter()
    {
        if (_explorerSnapshot is null || ProcessSearchBox is null || ExplorerGrid is null) return;
        string search = ProcessSearchBox.Text.Trim();
        var selection = (_explorerSnapshot.Entries
            .Where(p => !_noticeFilter || p.HasResourceNotice)
            .Where(p => search.Length == 0 || p.Name.Contains(search, StringComparison.OrdinalIgnoreCase)
                || p.ProcessId.ToString().Contains(search, StringComparison.Ordinal))
            .Select(p => new ExplorerRow(p))).ToArray();
        ExplorerGrid.ItemsSource = selection;
        ExplorerFilterCount.Text = $"{selection.Length:N0} of {_explorerSnapshot.Entries.Count:N0} loaded rows";
        if (ExplorerGrid.SelectedItem is null && ExplorerSelectedTitle is not null)
        {
            ExplorerSelectedTitle.Text = "No process selected";
            ExplorerSelectedSubtitle.Text = "Select a process with an available start identity.";
            InspectProcessButton.IsEnabled = false;
            ExplorerInspectionDetails.Text = "Select a row to investigate its executable.";
        }
    }

    private void Explorer_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (InspectProcessButton is null || ExplorerInspectionDetails is null) return;
        if (ExplorerGrid.SelectedItem is ExplorerRow row)
        {
            ExplorerSelectedTitle.Text = $"{row.Name} · PID {row.Pid}";
            ExplorerSelectedSubtitle.Text = row.Entry.StartUtcTicks.HasValue
                ? "Start identity available; can request an on-disk inspection."
                : "Start identity unavailable; executable inspection is disabled for this row.";
            ExplorerInspectionDetails.Text = $"CPU share: {row.Cpu} · Working set: {row.Memory}"
                + $"{Environment.NewLine}Resource notice: {row.Notice}"
                + $"{Environment.NewLine}Inspect executable to request its path, SHA-256 fingerprint and Authenticode status.";
            InspectProcessButton.IsEnabled = row.Entry.StartUtcTicks.HasValue && _explorerCancellation is null;
        }
        else
        {
            ExplorerSelectedTitle.Text = "No process selected";
            ExplorerSelectedSubtitle.Text = "Select an identifiable process.";
            ExplorerInspectionDetails.Text = "No executable inspection performed.";
            InspectProcessButton.IsEnabled = false;
        }
    }

    private async void InspectProcess_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _explorerCancellation is not null || ExplorerGrid.SelectedItem is not ExplorerRow row ||
            !row.Entry.StartUtcTicks.HasValue) return;
        var cancellation = new CancellationTokenSource();
        _explorerCancellation = cancellation;
        SetExplorerBusy(true);
        ExplorerInspectionDetails.Text = $"Inspecting {row.Name} (PID {row.Pid})…";
        try
        {
            var result = await Task.Run(() => _processExplorer.InspectAsync(row.Entry, cancellation.Token));
            if (_closed) return;
            var signature = result.Signature;
            string details = $"{result.Name} · PID {result.ProcessId}"
                + $"{Environment.NewLine}On-disk path: {Display(result.ExecutablePath)}"
                + $"{Environment.NewLine}File size: {(result.FileSizeBytes.HasValue ? result.FileSizeBytes.Value.ToString("N0") + " bytes" : "Unavailable")}"
                + $"{Environment.NewLine}SHA-256: {Display(result.Sha256)}"
                + $"{Environment.NewLine}Authenticode status: {Display(signature?.Status)}"
                + $"{Environment.NewLine}Signature type: {Display(signature?.SignatureType)}"
                + $"{Environment.NewLine}Signer certificate subject: {Display(signature?.SignerSubject)}"
                + $"{Environment.NewLine}Provider message: {Display(signature?.StatusMessage)}"
                + $"{Environment.NewLine}{Environment.NewLine}{result.Note}";
            if (signature?.Status is "HashMismatch" or "NotTrusted" or "NotSigned")
                details += $"{Environment.NewLine}Review the source and publisher before trusting the file; use Windows Security to investigate. This status alone does not establish malware.";
            ExplorerInspectionDetails.Text = details;
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!_closed) ExplorerInspectionDetails.Text = $"Inspection unavailable ({ex.GetType().Name}).";
        }
        finally { EndExplorerOperation(cancellation); }
    }

    private void SetExplorerBusy(bool busy)
    {
        RefreshExplorerButton.IsEnabled = !busy;
        ProcessSearchBox.IsEnabled = !busy;
        ProcessNoticeFilter.IsEnabled = !busy;
        ExplorerGrid.IsEnabled = !busy;
        InspectProcessButton.IsEnabled = !busy && ExplorerGrid.SelectedItem is ExplorerRow row && row.Entry.StartUtcTicks.HasValue;
    }

    private void EndExplorerOperation(CancellationTokenSource cancellation)
    {
        _explorerCancellation = null;
        cancellation.Dispose();
        if (!_closed) SetExplorerBusy(false);
    }

    public sealed record ExplorerRow(ProcessExplorerEntry Entry)
    {
        public string Name => Entry.Name;
        public int Pid => Entry.ProcessId;
        public string Cpu => FormatPercent(Entry.CpuPercent);
        public string Memory => Entry.WorkingSetBytes.HasValue ? $"{Entry.WorkingSetBytes.Value / 1048576.0:F1} MiB" : "—";
        public string Notice => Entry.HasResourceNotice ? "High usage" :
            Entry.CpuPercent is null && Entry.WorkingSetBytes is null ? "Unknown" : "None observed";
    }

    private async void RefreshNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _networkCancellation is not null) return;
        var cancellation = new CancellationTokenSource();
        _networkCancellation = cancellation;
        RefreshNetworkButton.IsEnabled = false;
        CancelNetworkButton.IsEnabled = true;
        ClearNetworkSnapshot();
        NetworkStatus.Text = "Reading Windows endpoint metadata…";
        try
        {
            var snapshot = await Task.Run(() => _networkReader.ReadAsync(cancellation.Token));
            if (_closed) return;
            cancellation.Token.ThrowIfCancellationRequested();
            _networkSnapshot = snapshot;
            NetworkTcpCount.Text = CountNetworkRows(snapshot.Tcp);
            NetworkUdpCount.Text = CountNetworkRows(snapshot.Udp);
            NetworkTcpSummary.Text = snapshot.Tcp.Available
                ? $"{snapshot.Tcp.Rows.Count(r => r.IsEstablished):N0} established in loaded rows" : "Provider unavailable";
            NetworkUdpSummary.Text = snapshot.Udp.Available ? "Local endpoints only" : "Provider unavailable";
            NetworkListenerCount.Text = snapshot.Tcp.Available
                ? snapshot.Tcp.Rows.Count(r => r.IsWildcardListener).ToString("N0") : "—";
            NetworkStatus.Text = $"Snapshot completed {snapshot.CapturedAt.LocalDateTime:T} · "
                + QuerySummary("TCP", snapshot.Tcp) + " · " + QuerySummary("UDP", snapshot.Udp);
            NetworkAdapterGrid.ItemsSource = snapshot.Adapters.Select(a => new NetworkAdapterRow(a)).ToArray();
            NetworkAdapterStatus.Text = snapshot.AdaptersAvailable
                ? $"{snapshot.Adapters.Count:N0} adapter rows" + (snapshot.AdaptersTruncated ? " · first 64 only" : "")
                : snapshot.AdapterNote ?? "Adapter metadata unavailable.";
            ApplyNetworkFilter();
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            if (!_closed) NetworkStatus.Text = "Refresh cancelled. No snapshot retained.";
        }
        catch (Exception ex)
        {
            if (!_closed)
            {
                ClearNetworkSnapshot();
                NetworkStatus.Text = $"Network snapshot unavailable ({ex.GetType().Name}).";
            }
        }
        finally
        {
            _networkCancellation = null;
            cancellation.Dispose();
            if (!_closed)
            {
                RefreshNetworkButton.IsEnabled = true;
                CancelNetworkButton.IsEnabled = false;
            }
        }
    }

    private void CancelNetwork_Click(object sender, RoutedEventArgs e)
    {
        _networkCancellation?.Cancel();
        CancelNetworkButton.IsEnabled = false;
    }

    private void ClearNetworkSnapshot()
    {
        _networkSnapshot = null;
        NetworkGrid.ItemsSource = null;
        NetworkAdapterGrid.ItemsSource = null;
        NetworkTcpCount.Text = NetworkUdpCount.Text = NetworkListenerCount.Text = "—";
        NetworkTcpSummary.Text = NetworkUdpSummary.Text = "Awaiting snapshot";
        NetworkFilterCount.Text = "No endpoint snapshot retained.";
        NetworkAdapterStatus.Text = "No adapter snapshot retained.";
        NetworkDetails.Text = "Select an endpoint to review its reported metadata.";
    }

    private static string CountNetworkRows(NetworkEndpointQuery query) =>
        query.Available ? query.Rows.Length.ToString("N0") : "—";

    private static string QuerySummary(string protocol, NetworkEndpointQuery query) =>
        query.Available ? $"{protocol}: {query.Rows.Length:N0} loaded" + (query.Truncated ? " (limited)" : "")
            : $"{protocol}: {query.Note ?? "unavailable"}";

    private void NetworkFilter_Changed(object sender, TextChangedEventArgs e) => ApplyNetworkFilter();

    private void CycleNetworkProtocol_Click(object sender, RoutedEventArgs e)
    {
        _networkProtocol = _networkProtocol switch { "All" => "TCP", "TCP" => "UDP", _ => "All" };
        NetworkProtocolButton.Content = $"Protocol: {_networkProtocol}";
        ApplyNetworkFilter();
    }

    private void ToggleNetworkNotice_Click(object sender, RoutedEventArgs e)
    {
        _networkWildcardsOnly = !_networkWildcardsOnly;
        NetworkNoticeButton.Content = _networkWildcardsOnly ? "Show all bindings" : "Show wildcard bindings only";
        ApplyNetworkFilter();
    }

    private void ApplyNetworkFilter()
    {
        if (_networkSnapshot is null || NetworkSearchBox is null || NetworkGrid is null) return;
        var all = _networkSnapshot.Tcp.Rows.Concat(_networkSnapshot.Udp.Rows);
        string search = NetworkSearchBox.Text.Trim();
        var rows = all.Where(r => _networkProtocol == "All" || r.Protocol == _networkProtocol)
            .Where(r => !_networkWildcardsOnly || r.Observation != "None classified")
            .Select(r => new NetworkRow(r))
            .Where(r => search.Length == 0 || new[] { r.Protocol, r.Local, r.Remote, r.State, r.Pid, r.Name, r.Scope }
                .Any(value => value.Contains(search, StringComparison.OrdinalIgnoreCase)))
            .ToArray();
        NetworkGrid.ItemsSource = rows;
        NetworkFilterCount.Text = $"{rows.Length:N0} of {all.Count():N0} loaded endpoint rows"
            + (!_networkSnapshot.Tcp.Available || !_networkSnapshot.Udp.Available ? " · incomplete provider coverage" : "");
        if (NetworkGrid.SelectedItem is null)
            NetworkDetails.Text = "Select an endpoint to review its reported metadata.";
    }

    private void Network_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (NetworkDetails is null) return;
        if (NetworkGrid.SelectedItem is not NetworkRow row)
        {
            NetworkDetails.Text = "Select an endpoint to review its reported metadata.";
            return;
        }
        var endpoint = row.Endpoint;
        string context = endpoint.IsWildcardListener
            ? "A wildcard TCP bind can accept connections on multiple interfaces, subject to firewall and routing. It does not prove external reachability."
            : endpoint.Protocol == "UDP"
                ? "UDP is connectionless. This snapshot reports a local binding, not remote peers or traffic."
                : "The peer address scope is descriptive. This snapshot does not identify the destination owner or show traffic content.";
        NetworkDetails.Text = $"{row.Protocol} · Local: {row.Local} · Remote: {row.Remote}"
            + $"{Environment.NewLine}State: {row.State} · PID: {row.Pid} · Current name lookup: {row.Name}"
            + $"{Environment.NewLine}Local scope: {NetworkAddressScope.Classify(endpoint.LocalAddress)} · Peer scope: {row.Scope}"
            + $"{Environment.NewLine}Observation: {endpoint.Observation}"
            + $"{Environment.NewLine}{Environment.NewLine}{context}"
            + $"{Environment.NewLine}PID/name mapping is best effort and may be stale or reused. Verify the associated application before drawing conclusions. Review unexpected activity in Windows Security or your trusted firewall. No malware verdict is produced.";
    }

    public sealed record NetworkRow(NetworkEndpoint Endpoint)
    {
        public string Protocol => Display(Endpoint.Protocol);
        public string Local => FormatEndpoint(Endpoint.LocalAddress, Endpoint.LocalPort);
        public string Remote => Endpoint.Protocol == "UDP" ? "Not reported" : FormatEndpoint(Endpoint.RemoteAddress, Endpoint.RemotePort);
        public string State => Endpoint.Protocol == "UDP" ? "Bound" : Display(Endpoint.State);
        public string Pid => Endpoint.ProcessId?.ToString() ?? "—";
        public string Name => Display(Endpoint.ProcessName);
        public string Scope => Endpoint.Scope;

        private static string FormatEndpoint(string? address, int? port)
        {
            if (string.IsNullOrWhiteSpace(address)) return "Unavailable";
            if (!port.HasValue) return address;
            return address.Contains(':') ? $"[{address}]:{port}" : $"{address}:{port}";
        }
    }

    public sealed record NetworkAdapterRow(NetworkAdapterReading Adapter)
    {
        public string Name => Adapter.Name;
        public string Type => Adapter.Type;
        public string Status => Adapter.Status;
        public string Received => FormatCounter(Adapter.BytesReceived);
        public string Sent => FormatCounter(Adapter.BytesSent);
        private static string FormatCounter(long? value) => value is >= 0
            ? $"{value.Value / 1048576.0:N2} MiB" : "—";
    }

    private async void RefreshStartup_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _startupCancellation is not null) return;
        var cancellation = new CancellationTokenSource();
        _startupCancellation = cancellation;
        SetStartupBusy(true);
        ClearStartupSnapshot();
        StartupStatus.Text = "Reading startup sources… Native task and service queries have separate 45s limits. Cancel is available.";
        try
        {
            var snapshot = await Task.Run(() => _startupReader.ReadAsync(cancellation.Token));
            if (_closed) return;
            cancellation.Token.ThrowIfCancellationRequested();
            _startupSnapshot = snapshot;
            StartupRegistryCount.Text = StartupCategoryCount(snapshot, "Registry");
            StartupFolderCount.Text = StartupCategoryCount(snapshot, "Startup folder");
            StartupTaskCount.Text = StartupCategoryCount(snapshot, "Scheduled task");
            StartupServiceCount.Text = StartupCategoryCount(snapshot, "Service");
            int available = snapshot.Sources.Count(s => s.Available);
            int partial = snapshot.Sources.Count(s => s.Available && (s.Truncated || s.Skipped > 0));
            StartupStatus.Text = $"Snapshot {snapshot.CapturedAt.LocalDateTime:T} · {available}/{snapshot.Sources.Count} sources available"
                + $" · {partial} limited/skipped sources · {snapshot.Entries.Count():N0} retained rows";
            StartupSourceGrid.ItemsSource = snapshot.Sources.Select(s => new StartupSourceRow(s)).ToArray();
            ApplyStartupFilter();
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            if (!_closed) StartupStatus.Text = "Refresh cancelled; no snapshot retained.";
        }
        catch (Exception ex)
        {
            if (!_closed)
            {
                ClearStartupSnapshot();
                StartupStatus.Text = $"Startup inventory unavailable ({ex.GetType().Name}).";
            }
        }
        finally { EndStartupOperation(cancellation); }
    }

    private void ClearStartupSnapshot()
    {
        _startupSnapshot = null;
        StartupGrid.ItemsSource = null;
        StartupSourceGrid.ItemsSource = null;
        StartupRegistryCount.Text = StartupFolderCount.Text = StartupTaskCount.Text = StartupServiceCount.Text = "—";
        StartupFilterCount.Text = "No startup inventory retained.";
        StartupSelectedTitle.Text = "No entry selected";
        StartupDetails.Text = "Select an entry to review its metadata.";
        InspectStartupButton.IsEnabled = false;
    }

    private static string StartupCategoryCount(StartupSnapshot snapshot, string category)
    {
        var sources = snapshot.Sources.Where(s => s.Category == category).ToArray();
        if (!sources.Any(s => s.Available)) return "—";
        return sources.Where(s => s.Available).Sum(s => s.Rows.Count).ToString("N0")
            + (sources.Any(s => !s.Available || s.Truncated || s.Skipped > 0) ? "*" : "");
    }

    private void StartupFilter_Changed(object sender, TextChangedEventArgs e) => ApplyStartupFilter();

    private void CycleStartupCategory_Click(object sender, RoutedEventArgs e)
    {
        _startupCategory = _startupCategory switch
        {
            "All" => "Registry", "Registry" => "Startup folder", "Startup folder" => "Scheduled task",
            "Scheduled task" => "Service", _ => "All"
        };
        StartupCategoryButton.Content = $"Category: {_startupCategory}";
        ApplyStartupFilter();
    }

    private void ToggleStartupUnresolved_Click(object sender, RoutedEventArgs e)
    {
        _startupUnresolvedOnly = !_startupUnresolvedOnly;
        StartupUnresolvedButton.Content = _startupUnresolvedOnly ? "Show all targets" : "Show unresolved targets only";
        ApplyStartupFilter();
    }

    private void ApplyStartupFilter()
    {
        if (_startupSnapshot is null || StartupSearchBox is null || StartupGrid is null) return;
        string search = StartupSearchBox.Text.Trim();
        var entries = _startupSnapshot.Entries.ToArray();
        var rows = entries.Where(s => _startupCategory == "All" || s.Category == _startupCategory)
            .Where(s => !_startupUnresolvedOnly || !s.CanInspect)
            .Select(s => new StartupRow(s))
            .Where(s => search.Length == 0 || new[] { s.Category, s.Name, s.Location, s.State, s.TargetText }
                .Any(value => value.Contains(search, StringComparison.OrdinalIgnoreCase)))
            .ToArray();
        StartupGrid.ItemsSource = rows;
        StartupFilterCount.Text = $"{rows.Length:N0} of {entries.Length:N0} retained rows";
        if (StartupGrid.SelectedItem is null) ShowStartupSelection(null);
    }

    private void Startup_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (StartupDetails is null || InspectStartupButton is null || StartupGrid is null) return;
        ShowStartupSelection(StartupGrid.SelectedItem as StartupRow);
    }

    private void ShowStartupSelection(StartupRow? row)
    {
        if (row is null)
        {
            StartupSelectedTitle.Text = "No entry selected";
            StartupDetails.Text = "Select an entry to review its metadata.";
            InspectStartupButton.IsEnabled = false;
            return;
        }
        StartupSelectedTitle.Text = $"{row.Category} · {row.Name}";
        StartupDetails.Text = FormatStartupContext(row);
        InspectStartupButton.IsEnabled = _startupCancellation is null && row.Entry.CanInspect;
    }

    private static string FormatStartupContext(StartupRow row) =>
        $"Location: {row.Location}{Environment.NewLine}State: {row.State}"
        + $"{Environment.NewLine}Candidate EXE: {row.TargetText}{Environment.NewLine}{row.Entry.Context}"
        + $"{Environment.NewLine}{Environment.NewLine}Verify unfamiliar entries with your trusted security software or the relevant Windows settings. Do not disable a service or task based only on this inventory."
        + (row.Entry.CanInspect ? $"{Environment.NewLine}Inspect candidate executable to read its fingerprint and signature status."
            : $"{Environment.NewLine}No unambiguous explicit EXE candidate. This is a coverage limitation, not a threat finding.");

    private async void InspectStartup_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _startupCancellation is not null || StartupGrid.SelectedItem is not StartupRow row ||
            !row.Entry.CanInspect) return;
        var cancellation = new CancellationTokenSource();
        _startupCancellation = cancellation;
        SetStartupBusy(true);
        StartupDetails.Text = FormatStartupContext(row) + $"{Environment.NewLine}{Environment.NewLine}Reading file metadata…";
        try
        {
            var result = await Task.Run(() => _startupReader.InspectAsync(row.Entry, cancellation.Token));
            if (_closed) return;
            cancellation.Token.ThrowIfCancellationRequested();
            var sig = result.Signature;
            StartupDetails.Text = FormatStartupContext(row)
                + $"{Environment.NewLine}{Environment.NewLine}Inspected path: {Display(result.Path)}"
                + $"{Environment.NewLine}Size: {(result.Bytes.HasValue ? result.Bytes.Value.ToString("N0") + " bytes" : "Unavailable")}"
                + $"{Environment.NewLine}SHA-256: {Display(result.Sha256)}"
                + $"{Environment.NewLine}Authenticode: {Display(sig?.Status)}"
                + $"{Environment.NewLine}Signer certificate subject: {Display(sig?.SignerSubject)}"
                + $"{Environment.NewLine}Signature type: {Display(sig?.SignatureType)}"
                + $"{Environment.NewLine}{Environment.NewLine}{result.Note}";
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            if (!_closed) StartupDetails.Text = FormatStartupContext(row) + $"{Environment.NewLine}Inspection cancelled.";
        }
        catch (Exception ex)
        {
            if (!_closed) StartupDetails.Text = FormatStartupContext(row) + $"{Environment.NewLine}Inspection unavailable ({ex.GetType().Name}).";
        }
        finally { EndStartupOperation(cancellation); }
    }

    private void CancelStartup_Click(object sender, RoutedEventArgs e)
    {
        _startupCancellation?.Cancel();
        CancelStartupButton.IsEnabled = false;
    }

    private void SetStartupBusy(bool busy)
    {
        RefreshStartupButton.IsEnabled = !busy;
        CancelStartupButton.IsEnabled = busy;
        StartupSearchBox.IsEnabled = !busy;
        StartupCategoryButton.IsEnabled = !busy;
        StartupUnresolvedButton.IsEnabled = !busy;
        StartupGrid.IsEnabled = !busy;
        InspectStartupButton.IsEnabled = !busy && StartupGrid.SelectedItem is StartupRow row && row.Entry.CanInspect;
    }

    private void EndStartupOperation(CancellationTokenSource cancellation)
    {
        _startupCancellation = null;
        cancellation.Dispose();
        if (!_closed) SetStartupBusy(false);
    }

    public sealed record StartupRow(StartupEntry Entry)
    {
        public string Category => Entry.Category;
        public string Name => Entry.Name;
        public string Location => Entry.Location;
        public string State => Entry.State;
        public string TargetText => Entry.Target ?? "Unresolved";
    }

    public sealed record StartupSourceRow(StartupSource Source)
    {
        public string Name => Source.Name;
        public string Count => Source.Available ? Source.Rows.Count.ToString("N0") : "—";
        public string Coverage => !Source.Available ? "Unavailable" : Source.Truncated || Source.Skipped > 0 ? "Limited" : "Read";
        public string Skipped => Source.Available ? Source.Skipped.ToString("N0") : "—";
        public string Note => Source.Note ?? (Source.Truncated ? "Row limit reached" : Source.Skipped > 0 ? "Some entries skipped" : "—");
    }

    private void OpenAssessment_Click(object sender, RoutedEventArgs e) => SelectPage("Security assessment");

    private void EvaluateAssessment_Click(object sender, RoutedEventArgs e) => RenderAssessment();

    private void RenderAssessment()
    {
        if (_closed || AssessmentFindingGrid is null) return;
        _assessment = BuildCurrentAssessment();
        AssessmentHeadline.Text = _assessment.Headline;
        AssessmentHeadline.Foreground = _assessment.UrgentCount > 0 ? Brushes.LightSalmon :
            _assessment.ReviewCount > 0 ? Brushes.Wheat : (Brush)FindResource("TextPrimary");
        AssessmentTimestamp.Text = $"Evaluated {_assessment.EvaluatedAt.LocalDateTime:g} · local session snapshots only";
        AssessmentUrgentCount.Text = _assessment.UrgentCount.ToString("N0");
        AssessmentReviewCount.Text = _assessment.ReviewCount.ToString("N0");
        AssessmentContextCount.Text = _assessment.ContextCount.ToString("N0");
        AssessmentCoverageCount.Text = $"{_assessment.UsableModules}/{_assessment.Coverage.Count}";
        AssessmentCoverageList.ItemsSource = _assessment.Coverage.Select(c => new AssessmentCoverageDisplayRow(c)).ToArray();
        ApplyAssessmentFilter();
    }

    private void CycleAssessmentFilter_Click(object sender, RoutedEventArgs e)
    {
        _assessmentFilter = _assessmentFilter switch
        {
            null => ReviewPriority.UrgentReview,
            ReviewPriority.UrgentReview => ReviewPriority.Review,
            ReviewPriority.Review => ReviewPriority.Context,
            _ => null
        };
        AssessmentFilterButton.Content = "Priority: " + (_assessmentFilter.HasValue
            ? AssessmentPriorityLabel(_assessmentFilter.Value) : "All");
        ApplyAssessmentFilter();
    }

    private void ApplyAssessmentFilter()
    {
        if (_assessment is null || AssessmentFindingGrid is null) return;
        var rows = _assessment.Findings.Where(f => !_assessmentFilter.HasValue || f.Priority == _assessmentFilter)
            .Select(f => new AssessmentFindingDisplayRow(f)).ToArray();
        AssessmentFindingGrid.ItemsSource = rows;
        AssessmentFindingCount.Text = $"{rows.Length:N0} of {_assessment.Findings.Count:N0} observations"
            + (_assessment.Findings.Count == 0 ? " · review coverage before drawing conclusions" : "");
        if (AssessmentFindingGrid.SelectedItem is null) ShowAssessmentFinding(null);
    }

    private void AssessmentFinding_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (AssessmentSelectedDetail is null || AssessmentFindingGrid is null || AssessmentSourceButton is null || AssessmentExplainButton is null || AssessmentRemediationButton is null) return;
        ShowAssessmentFinding(AssessmentFindingGrid.SelectedItem as AssessmentFindingDisplayRow);
    }

    private void ShowAssessmentFinding(AssessmentFindingDisplayRow? row)
    {
        if (row is null)
        {
            AssessmentSelectedTitle.Text = "Select an observation";
            AssessmentSelectedDetail.Text = "Evidence and review guidance appear here. No system changes are made.";
            AssessmentSourceButton.IsEnabled = false;
            AssessmentExplainButton.IsEnabled = false;
            AssessmentRemediationButton.IsEnabled = false;
            return;
        }
        var f = row.Finding;
        AssessmentSelectedTitle.Text = f.Title;
        AssessmentSelectedDetail.Text = $"{row.Priority} · {row.Kind} · {f.ObservedAt.LocalDateTime:g}"
            + $"{Environment.NewLine}{Environment.NewLine}Evidence: {f.Evidence}"
            + $"{Environment.NewLine}{Environment.NewLine}Interpretation: {f.Interpretation}"
            + $"{Environment.NewLine}{Environment.NewLine}Recommended review: {f.Recommendation}";
        AssessmentSourceButton.IsEnabled = true;
        AssessmentExplainButton.IsEnabled = SecurityAssistant.Rule(f.Id) is not null;
        AssessmentRemediationButton.IsEnabled = GuidedRemediationEngine.GetRecipe(f.Id) is not null;
    }

    private void OpenAssessmentSource_Click(object sender, RoutedEventArgs e)
    {
        if (AssessmentFindingGrid.SelectedItem is AssessmentFindingDisplayRow row)
            SelectPage(row.Module);
    }

    private void OpenCoverageSource_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string module }) SelectPage(module);
    }

    private static string AssessmentPriorityLabel(ReviewPriority priority) => priority switch
    {
        ReviewPriority.UrgentReview => "Urgent review",
        ReviewPriority.Review => "Review",
        _ => "Context"
    };

    public sealed record AssessmentFindingDisplayRow(AssessmentFinding Finding)
    {
        public string Module => Finding.Module;
        public string Title => Finding.Title;
        public string Priority => AssessmentPriorityLabel(Finding.Priority);
        public string Kind => Finding.Kind switch
        {
            EvidenceKind.ProviderReported => "Provider reported",
            EvidenceKind.HeuristicObservation => "Heuristic observation",
            _ => "Operational context"
        };
    }

    public sealed record AssessmentCoverageDisplayRow(AssessmentCoverageRow Row)
    {
        public string Module => Row.Module;
        public string State => Row.Coverage switch
        {
            EvidenceCoverage.Available => "Available within scope",
            EvidenceCoverage.Limited => "Limited",
            EvidenceCoverage.Unavailable => "Unavailable",
            EvidenceCoverage.Stale => "Stale / paused",
            _ => "No retained snapshot"
        };
        public string Timestamp => Row.ObservedAt.HasValue ? $"Observed {Row.ObservedAt.Value.LocalDateTime:g}" : "No observation time";
        public string Detail => Row.Detail;
    }

    private SecurityAssessment BuildCurrentAssessment() =>
        SecurityAssessmentEngine.Evaluate(new AssessmentInput(
            _assessmentDefender, _assessmentFile, _explorerSnapshot,
            _networkSnapshot, _startupSnapshot, _assessmentHealth, _paused), DateTimeOffset.Now);

    public sealed record AssistantChoice(string Id, string Label);
    private AssistantLanguage SelectedAssistantLanguage => AssistantLanguageBox.SelectedIndex == 1
        ? AssistantLanguage.Sinhala : AssistantLanguage.English;
    private string SelectedAssistantModel => AssistantModelBox.SelectedIndex == 1
        ? SecurityAssistant.SmallModel : SecurityAssistant.DefaultModel;
    private string SelectedAssistantScope => (AssistantScopeBox.SelectedValue as string) ?? SecurityAssistant.Overview;

    private void RefreshAssistantEvidence_Click(object sender, RoutedEventArgs e) =>
        RefreshAssistantEvidence();

    private void RefreshAssistantEvidence(string? requested = null)
    {
        if (_closed || _assistantCancellation is not null || AssistantScopeBox is null) return;
        string prior = requested ?? SelectedAssistantScope;
        var assessment = BuildCurrentAssessment();
        var context = SecurityAssistant.Capture(assessment);
        var choices = new List<AssistantChoice> { new(SecurityAssistant.Overview, "All assessment observations") };
        choices.AddRange(context.Findings.Select(f => new AssistantChoice(f.Id,
            $"{SecurityAssistant.Rule(f.Id)!.Title} · {f.Priority}")));
        AssistantScopeBox.ItemsSource = choices;
        AssistantScopeBox.SelectedValue = SecurityAssistant.HasSelection(context, prior) ? prior : SecurityAssistant.Overview;
        if (AssistantScopeBox.SelectedIndex < 0) AssistantScopeBox.SelectedIndex = 0;
        int usable = context.Coverage.Count(c => c.State is "Available" or "Limited");
        AssistantEvidenceState.Text = $"{usable}/6 usable module snapshots · {context.Findings.Count} observations · {assessment.EvaluatedAt.LocalDateTime:t}"
            + (prior != SelectedAssistantScope ? " · previous observation no longer available" : "");
        InvalidateAssistantPreview();
    }

    private void ExplainAssessmentFinding_Click(object sender, RoutedEventArgs e)
    {
        if (AssessmentFindingGrid.SelectedItem is not AssessmentFindingDisplayRow row) return;
        SelectPage("AI assistant");
        RefreshAssistantEvidence(row.Finding.Id);
    }

    private void AssistantOptionChanged(object sender, SelectionChangedEventArgs e) => AssistantInputChanged();
    private void AssistantQuestionChanged(object sender, TextChangedEventArgs e) => AssistantInputChanged();
    private void AssistantKeyChanged(object sender, RoutedEventArgs e) => AssistantInputChanged();

    private void AssistantInputChanged()
    {
        bool hadPreview = _assistantPrepared is not null;
        InvalidateAssistantPreview();
        if (hadPreview && AssistantStatus is not null && !_closed)
            AssistantStatus.Text = "Inputs changed. Prepare a new request before sending.";
    }

    private void InvalidateAssistantPreview()
    {
        _assistantPrepared = null;
        _assistantPreparedQuestion = null;
        _assistantFallback = null;
        if (AssistantPreview is null || AssistantSendButton is null) return;
        AssistantPreview.Text = "No request prepared. Preview again after changes.";
        AssistantSendButton.IsEnabled = false;
    }

    private void AssistantClearKey_Click(object sender, RoutedEventArgs e)
    {
        AssistantApiKey.Clear();
        InvalidateAssistantPreview();
        AssistantOverviewState.Text = "Offline ready";
        AssistantStatus.Text = "API key cleared. Local explanations remain available.";
    }

    private void AssistantClearChat_Click(object sender, RoutedEventArgs e)
    {
        if (_assistantCancellation is not null) return;
        _assistantMessages.Clear();
        AssistantTranscript.Text = "No messages yet.";
        InvalidateAssistantPreview();
        AssistantStatus.Text = "Conversation cleared. No cloud request made.";
    }

    private void AppendAssistantMessage(string header, string message)
    {
        _assistantMessages.Add($"{header}{Environment.NewLine}{message}");
        while (_assistantMessages.Count > 16) _assistantMessages.RemoveAt(0);
        AssistantTranscript.Text = string.Join(Environment.NewLine + Environment.NewLine, _assistantMessages);
        AssistantTranscript.ScrollToEnd();
    }

    private bool TryCurrentAssistantSelection(out SecurityAssessment assessment, out AssistantContext context)
    {
        string prior = SelectedAssistantScope;
        assessment = BuildCurrentAssessment();
        context = SecurityAssistant.Capture(assessment);
        if (SecurityAssistant.HasSelection(context, prior))
        {
            // The actual evaluation is current even when the user has left the page open.
            int usable = context.Coverage.Count(c => c.State is "Available" or "Limited");
            AssistantEvidenceState.Text = $"{usable}/6 usable module snapshots · {context.Findings.Count} observations · {assessment.EvaluatedAt.LocalDateTime:t}";
            return true;
        }
        RefreshAssistantEvidence();
        AssistantStatus.Text = "That observation is no longer present in current evidence. Select again.";
        return false;
    }

    private void AssistantLocal_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _assistantCancellation is not null) return;
        if (!TryCurrentAssistantSelection(out _, out var context)) return;
        InvalidateAssistantPreview();
        AppendAssistantMessage("LOCAL · rule-based explanation",
            SecurityAssistant.ExplainLocal(context, SelectedAssistantScope, SelectedAssistantLanguage));
        AssistantStatus.Text = "Local explanation generated. No cloud request made.";
    }

    private void AssistantPreview_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _assistantCancellation is not null) return;
        InvalidateAssistantPreview();
        if (!TryCurrentAssistantSelection(out var assessment, out var context)) return;
        string question = AssistantQuestion.Text.Trim();
        string key = AssistantApiKey.Password;
        if (key.Length > 0 && question.Contains(key, StringComparison.Ordinal))
        {
            AssistantStatus.Text = "Remove the API key from the question. Keys must not appear in prompts.";
            return;
        }
        try
        {
            _assistantPrepared = SecurityAssistant.Prepare(assessment, SelectedAssistantScope, question,
                SelectedAssistantLanguage, SelectedAssistantModel);
            _assistantPreparedAt = DateTimeOffset.UtcNow;
            _assistantPreparedQuestion = question;
            _assistantFallback = SecurityAssistant.ExplainLocal(context, SelectedAssistantScope, SelectedAssistantLanguage);
            AssistantPreview.Text = _assistantPrepared.Payload;
            AssistantPreview.ScrollToHome();
            AssistantSendButton.IsEnabled = true;
            AssistantStatus.Text = "Preview ready. No data has been sent. Review and approve within two minutes.";
        }
        catch (ArgumentException)
        {
            AssistantStatus.Text = "Enter a question (1–1000 characters) and select available evidence.";
        }
    }

    private void SetAssistantBusy(bool busy)
    {
        AssistantRefreshButton.IsEnabled = AssistantLocalButton.IsEnabled = AssistantPreviewButton.IsEnabled =
            AssistantQuestion.IsEnabled = AssistantScopeBox.IsEnabled = AssistantLanguageBox.IsEnabled =
            AssistantModelBox.IsEnabled = AssistantApiKey.IsEnabled = AssistantClearKeyButton.IsEnabled =
            AssistantClearChatButton.IsEnabled = !busy;
        AssistantCancelButton.IsEnabled = busy;
        AssistantSendButton.IsEnabled = !busy && _assistantPrepared is not null;
    }

    private async void AssistantSend_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _assistantCancellation is not null || _assistantPrepared is null) return;
        var request = _assistantPrepared;
        string apiKey = AssistantApiKey.Password;
        if (!GroqAssistantClient.ValidCredential(apiKey))
        {
            AssistantStatus.Text = "Enter a valid Groq API key in the masked key field, then preview again.";
            return;
        }
        TimeSpan age = DateTimeOffset.UtcNow - _assistantPreparedAt;
        if (age < TimeSpan.Zero || age > TimeSpan.FromMinutes(2))
        {
            InvalidateAssistantPreview();
            AssistantStatus.Text = "Preview expired. Prepare a fresh request.";
            return;
        }
        if (request.Payload.Contains(apiKey, StringComparison.Ordinal))
        {
            InvalidateAssistantPreview();
            AssistantStatus.Text = "Remove the key from the prompt and prepare a fresh request.";
            return;
        }
        if (MessageBox.Show(this, "Send the exact displayed request to api.groq.com over HTTPS? Your typed question and the summarized observations leave this device. Groq account limits and data handling terms apply. The API key is sent only as an authorization header. No files or automatic actions are included.",
                "Approve cloud AI request", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            AssistantStatus.Text = "Request not approved. No data sent.";
            return;
        }
        age = DateTimeOffset.UtcNow - _assistantPreparedAt;
        if (age < TimeSpan.Zero || age > TimeSpan.FromMinutes(2))
        {
            InvalidateAssistantPreview();
            AssistantStatus.Text = "Preview expired during confirmation. Prepare a fresh request.";
            return;
        }
        // Single use of the approved text; a retry requires another preview and confirmation.
        string question = _assistantPreparedQuestion ?? "";
        string fallback = _assistantFallback ?? "";
        var cancellation = new CancellationTokenSource();
        _assistantCancellation = cancellation;
        SetAssistantBusy(true);
        AssistantStatus.Text = "Sending approved request…";
        AppendAssistantMessage("YOU · submitted question", question);
        try
        {
            var reply = await _assistantClient.SendAsync(request, apiKey, true, cancellation.Token);
            if (_closed) return;
            if (reply.Status == AssistantReplyStatus.Success && reply.Answer is not null)
            {
                AppendAssistantMessage("GROQ AI · unverified suggestions", reply.Answer);
                AssistantOverviewState.Text = "Cloud reply received";
                AssistantStatus.Text = "Cloud reply received. Verify guidance with the source module before acting.";
            }
            else
            {
                AssistantStatus.Text = reply.Status switch
                {
                    AssistantReplyStatus.Cancelled => "Request cancelled. Already transmitted text cannot be recalled.",
                    AssistantReplyStatus.TimedOut => "Cloud request timed out.",
                    AssistantReplyStatus.Unauthorized => "Groq rejected the key or account access.",
                    AssistantReplyStatus.RateLimited => "Groq usage limit reached.",
                    AssistantReplyStatus.InvalidRequest => "Request or model unavailable for this account.",
                    AssistantReplyStatus.InvalidResponse => "Provider returned no usable final answer.",
                    _ => "Cloud AI unavailable."
                };
                if (reply.Status != AssistantReplyStatus.Cancelled && fallback.Length > 0)
                {
                    AppendAssistantMessage("LOCAL FALLBACK · not a cloud response", fallback);
                    AssistantStatus.Text += " A local explanation is shown instead.";
                }
            }
        }
        finally
        {
            _assistantCancellation = null;
            cancellation.Dispose();
            if (!_closed)
            {
                InvalidateAssistantPreview();
                SetAssistantBusy(false);
            }
        }
    }

    private void AssistantCancel_Click(object sender, RoutedEventArgs e)
    {
        _assistantCancellation?.Cancel();
        AssistantCancelButton.IsEnabled = false;
        AssistantStatus.Text = "Cancellation requested…";
    }

    public sealed record RemediationQueueRow(string Id, string Title, ReviewPriority Priority,
        bool IsCurrent, string Summary);
    public sealed record RemediationStepRow(string Status, string Description);

    private void OpenAssessmentRemediation_Click(object sender, RoutedEventArgs e)
    {
        if (AssessmentFindingGrid.SelectedItem is not AssessmentFindingDisplayRow row) return;
        SelectPage("Guided remediation");
        RefreshRemediationQueue(row.Finding.Id);
    }

    private void RefreshRemediation_Click(object sender, RoutedEventArgs e)
    {
        RefreshRemediationQueue();
        RemediationStatus.Text = "Current assessment observations refreshed from retained module snapshots. No new provider scan was started.";
    }

    private void RefreshRemediationQueue(string? requested = null)
    {
        if (_closed || RemediationQueue is null) return;
        string? selected = requested ?? (RemediationQueue.SelectedItem as RemediationQueueRow)?.Id;
        var assessment = BuildCurrentAssessment();
        var findings = GuidedRemediationEngine.Candidates(assessment);
        var current = findings.ToDictionary(f => f.Id, StringComparer.Ordinal);
        var ids = current.Keys.Concat(_remediation.Plans.Select(p => p.Recipe.RuleId)).Distinct(StringComparer.Ordinal);
        var rows = new List<RemediationQueueRow>();
        foreach (string id in ids)
        {
            var recipe = GuidedRemediationEngine.GetRecipe(id);
            if (recipe is null) continue;
            current.TryGetValue(id, out var finding);
            var plan = _remediation.Find(id);
            var priority = finding?.Priority ?? plan!.OriginalPriority;
            string state = finding is not null ? "Assessment observation" : "Retained session checklist";
            string progress = plan is null ? "Not approved" :
                $"{plan.ReviewedSteps}/{recipe.Steps.Count} steps user-reviewed";
            rows.Add(new(id, recipe.Title, priority, finding is not null,
                $"{AssessmentPriorityLabel(priority)} · {recipe.Module} · {state} · {progress}"));
        }
        rows = rows.OrderBy(r => r.Priority).ThenBy(r => r.Title, StringComparer.Ordinal).ToList();
        RemediationQueue.ItemsSource = rows;
        RemediationQueue.SelectedItem = rows.FirstOrDefault(r => r.Id == selected) ?? rows.FirstOrDefault();
        RemediationCurrentCount.Text = findings.Count.ToString();
        RemediationApprovedCount.Text = _remediation.Plans.Count.ToString();
        RemediationReviewedCount.Text = $"{_remediation.Plans.Sum(p => p.ReviewedSteps)} / {_remediation.Plans.Sum(p => p.Recipe.Steps.Count)}";
        RemediationUpdated.Text = $"{assessment.EvaluatedAt.LocalDateTime:t} · {assessment.UsableModules}/6 usable module snapshots · Session only"
            + (rows.Count == 0 ? " · No current observations. Refresh source modules first." : "");
        RenderRemediationSelection();
    }

    private void RemediationQueue_SelectionChanged(object sender, SelectionChangedEventArgs e) =>
        RenderRemediationSelection();

    private void RenderRemediationSelection()
    {
        if (RemediationPlanTitle is null || RemediationRecheckTime is null || RemediationQueue is null) return;
        var row = RemediationQueue.SelectedItem as RemediationQueueRow;
        var recipe = GuidedRemediationEngine.GetRecipe(row?.Id);
        var plan = _remediation.Find(row?.Id);
        RemediationApproveButton.IsEnabled = row?.IsCurrent == true && recipe is not null && plan is null;
        RemediationMarkButton.IsEnabled = plan is not null && !plan.ChecklistComplete;
        RemediationResetButton.IsEnabled = plan is not null;
        RemediationSourceButton.IsEnabled = recipe is not null;
        RemediationWindowsButton.IsEnabled = recipe?.WindowsSecurityRelevant == true;
        RemediationRecheckButton.IsEnabled = plan?.ChecklistComplete == true;
        RemediationProgress.Maximum = Math.Max(1, recipe?.Steps.Count ?? 3);
        RemediationProgress.Value = plan?.ReviewedSteps ?? 0;
        if (recipe is null || row is null)
        {
            RemediationPlanTitle.Text = "Select an observation";
            RemediationPlanMeta.Text = "No plan selected.";
            RemediationCaution.Text = "Refresh the relevant source modules and assessment. A missing finding does not establish safety.";
            RemediationSteps.ItemsSource = null;
            RemediationProgressLabel.Text = "No approved checklist.";
        }
        else
        {
            RemediationPlanTitle.Text = recipe.Title;
            RemediationPlanMeta.Text = row.Summary + (plan is null ? "" : $" · Approved {plan.ApprovedAt.LocalDateTime:g}");
            RemediationCaution.Text = recipe.Caution;
            RemediationSteps.ItemsSource = recipe.Steps.Select((description, index) =>
                new RemediationStepRow($"Step {index + 1} · " + (plan is not null && index < plan.ReviewedSteps
                    ? "User reviewed" : plan is null ? "Preview" : index == plan.ReviewedSteps ? "Next review" : "Pending"), description)).ToArray();
            RemediationProgressLabel.Text = plan is null ? "Approve to begin tracking." :
                $"{plan.ReviewedSteps}/{recipe.Steps.Count} steps user-reviewed. This does not establish successful remediation.";
        }

        var recheck = plan?.LastRecheck;
        RemediationRecheckTitle.Text = recheck is null ? "No follow-up comparison" : RecheckLabel(recheck.Outcome);
        RemediationRecheckDetail.Text = recheck?.Explanation ?? "A missing observation is not proof of remediation or device safety.";
        RemediationRecheckTime.Text = recheck is null ? "—" :
            $"Last comparison {recheck.CheckedAt.LocalDateTime:g} · source snapshot "
            + (recheck.SourceObservedAt.HasValue ? recheck.SourceObservedAt.Value.LocalDateTime.ToString("g") : "unavailable");
    }

    private static string RecheckLabel(RecheckOutcome outcome) => outcome switch
    {
        RecheckOutcome.ChecklistIncomplete => "Checklist incomplete",
        RecheckOutcome.NeedsFreshData => "New source snapshot required",
        RecheckOutcome.InconclusiveCoverage => "Inconclusive · limited coverage",
        RecheckOutcome.StillObserved => "Observation still reported",
        RecheckOutcome.DifferentOrUnknownScope => "Inconclusive · scope not comparable",
        RecheckOutcome.NotObservedInNewSnapshot => "Rule not reported in newer snapshot",
        _ => "Not assessed"
    };

    private void RemediationApprove_Click(object sender, RoutedEventArgs e)
    {
        if (RemediationQueue.SelectedItem is not RemediationQueueRow row ||
            GuidedRemediationEngine.GetRecipe(row.Id) is not { } recipe) return;
        if (MessageBox.Show(this, $"Approve this manual checklist?{Environment.NewLine}{recipe.Title}{Environment.NewLine}{Environment.NewLine}You will review each step yourself. SentinelAI will not execute repair commands, change settings, or remove anything. Progress is kept in memory for this session.",
                "Approve review checklist", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            RemediationStatus.Text = "Checklist not approved.";
            return;
        }
        var assessment = BuildCurrentAssessment();
        bool ok = GuidedRemediationEngine.Approve(_remediation, assessment, row.Id, DateTimeOffset.Now, true);
        RefreshRemediationQueue(row.Id);
        RemediationStatus.Text = ok ? "Checklist approved. Review the next step yourself before marking it reviewed." :
            "Observation is no longer available for approval, or a checklist already exists. Refresh the source module.";
    }

    private void RemediationMark_Click(object sender, RoutedEventArgs e)
    {
        if (RemediationQueue.SelectedItem is not RemediationQueueRow row ||
            _remediation.Find(row.Id) is not { } plan || plan.NextStep is not { } step) return;
        if (MessageBox.Show(this, $"Mark this step as reviewed by you?{Environment.NewLine}{Environment.NewLine}{step}{Environment.NewLine}{Environment.NewLine}This records your review only, not a successful fix.",
                "Confirm reviewed step", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            RemediationStatus.Text = "Step left unchanged.";
            return;
        }
        bool ok = _remediation.MarkNext(row.Id, DateTimeOffset.Now);
        RefreshRemediationQueue(row.Id);
        RemediationStatus.Text = !ok ? "Progress could not be updated; check the selected plan and system time." :
            plan.ChecklistComplete ? "Checklist reviewed. Collect a newer snapshot from the original source, then recheck." :
            "Step marked user-reviewed. Continue with the next step.";
    }

    private void RemediationSource_Click(object sender, RoutedEventArgs e)
    {
        if (RemediationQueue.SelectedItem is RemediationQueueRow row &&
            GuidedRemediationEngine.GetRecipe(row.Id) is { } recipe)
            SelectPage(recipe.Module);
    }

    private void RemediationRecheck_Click(object sender, RoutedEventArgs e)
    {
        if (RemediationQueue.SelectedItem is not RemediationQueueRow row) return;
        var assessment = BuildCurrentAssessment();
        var result = GuidedRemediationEngine.Recheck(_remediation, row.Id, assessment, DateTimeOffset.Now);
        RefreshRemediationQueue(row.Id);
        RemediationStatus.Text = result is null ? "No approved checklist to compare." : "Comparison recorded for this session. Read the outcome below.";
    }

    private void RemediationReset_Click(object sender, RoutedEventArgs e)
    {
        if (RemediationQueue.SelectedItem is not RemediationQueueRow row ||
            _remediation.Find(row.Id) is null) return;
        bool confirmed = MessageBox.Show(this, "Reset this session checklist and its recorded comparison? This does not undo or modify any Windows actions.",
            "Reset review checklist", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;
        if (!_remediation.Reset(row.Id, confirmed)) return;
        RefreshRemediationQueue(row.Id);
        RemediationStatus.Text = "Checklist reset. Approve again if the observation is still available.";
    }

    public sealed record HistoryDisplayRow(HistoryEntry Entry)
    {
        public string Label => $"{HistoryReportFormatter.Category(Entry.Kind)} · {Entry.SavedAt.LocalDateTime:g}";
        public string Summary => HistoryReportFormatter.Summary(Entry);
    }
    public sealed record HistoryTrendRow(string When, int Total, string Detail);
    public sealed record HistoryPlanChoice(string Id, string Label);

    private void RefreshHistoryPlans()
    {
        string? previous = HistoryPlanBox.SelectedValue as string;
        var plans = _remediation.Plans.Select(p => new HistoryPlanChoice(p.Recipe.RuleId,
            $"{p.Recipe.Title} · {p.ReviewedSteps}/{p.Recipe.Steps.Count} reviewed")).ToArray();
        HistoryPlanBox.ItemsSource = plans;
        if (plans.Any(p => p.Id == previous)) HistoryPlanBox.SelectedValue = previous;
        else HistoryPlanBox.SelectedIndex = plans.Length > 0 ? 0 : -1;
        SetHistoryControls();
    }

    private async void EnterHistoryPage()
    {
        if (_closed || _historyBusy) return;
        RefreshHistoryPlans();
        await OperateHistoryAsync(store => store.Read(), "Loading saved summaries…", "History loaded.");
    }

    private async void HistoryRefresh_Click(object sender, RoutedEventArgs e)
    {
        if (_historyBusy) return;
        RefreshHistoryPlans();
        await OperateHistoryAsync(store => store.Read(), "Reloading…", "History reloaded.");
    }

    private void SetHistoryControls()
    {
        if (_closed || HistoryClearButton is null || HistorySavePlanButton is null) return;
        bool ready = !_historyBusy;
        HistorySaveAssessmentButton.IsEnabled = ready;
        HistorySaveInventoryButton.IsEnabled = ready && _assessmentFile is not null;
        HistoryRefreshButton.IsEnabled = ready;
        HistoryPlanBox.IsEnabled = ready;
        HistorySavePlanButton.IsEnabled = ready && _remediation.Plans.Count > 0;
        HistoryFilterBox.IsEnabled = ready;
        HistoryList.IsEnabled = ready;
        HistoryCsvButton.IsEnabled = HistoryHtmlButton.IsEnabled = ready && _historyLoaded && VisibleHistory().Count > 0;
        HistoryDeleteButton.IsEnabled = ready && _historyLoaded && HistoryList.SelectedItem is HistoryDisplayRow;
        HistoryClearButton.IsEnabled = ready && _historyLoaded && (_historyRecords.Count > 0 || _historyInvalid > 0);
    }

    private async Task OperateHistoryAsync(Func<SqliteHistoryStore, HistoryReadResult> operation,
        string pending, string success)
    {
        if (_closed || _historyBusy) return;
        _historyBusy = true;
        SetHistoryControls();
        HistoryStatus.Text = pending;
        try
        {
            var read = await Task.Run(() => operation(new SqliteHistoryStore(SqliteHistoryStore.DefaultPath)));
            if (_closed) return;
            _historyRecords = read.Records;
            _historyInvalid = read.InvalidRows;
            _historyLoaded = true;
            RenderHistory();
            HistoryStatus.Text = success + $" {read.Records.Count}/{HistorySchema.MaxRecords} retained summary records." +
                (read.InvalidRows > 0 ? $" {read.InvalidRows} invalid rows were excluded." : "");
        }
        catch (Exception ex)
        {
            if (!_closed)
            {
                _historyLoaded = false;
                _historyRecords = Array.Empty<HistoryEntry>();
                _historyInvalid = 0;
                RenderHistory();
                HistoryStatus.Text = $"History operation could not be completed ({ex.GetType().Name}). Reload to check the current database before retrying.";
            }
        }
        finally
        {
            _historyBusy = false;
            if (!_closed) SetHistoryControls();
        }
    }

    private async Task SaveHistoryAsync(HistoryEntry entry)
    {
        if (_closed || _historyBusy) return;
        string preview = $"{HistoryReportFormatter.Category(entry.Kind)}{Environment.NewLine}{HistoryReportFormatter.Summary(entry)}"
            + $"{Environment.NewLine}{HistoryReportFormatter.Detail(entry)}{Environment.NewLine}{Environment.NewLine}"
            + "Save this reduced summary to the local SQLite database? It will persist across app restarts. The oldest entry may be removed at the 250-record limit. No raw files or AI text are included.";
        if (MessageBox.Show(this, preview, "Approve saved summary",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            HistoryStatus.Text = "Summary not saved.";
            return;
        }
        entry = entry with { SavedAt = DateTimeOffset.Now };
        await OperateHistoryAsync(store => { store.Save(entry); return store.Read(); }, "Saving approved summary…", "Summary saved.");
    }

    private async void HistorySaveAssessment_Click(object sender, RoutedEventArgs e)
    {
        if (_historyBusy || _closed) return;
        try
        {
            var assessment = BuildCurrentAssessment();
            await SaveHistoryAsync(HistorySummaryFactory.FromAssessment(assessment, DateTimeOffset.Now));
        }
        catch (ArgumentException) { HistoryStatus.Text = "A valid summary could not be created. Refresh the source modules and check the system clock."; }
    }

    private async void HistorySaveInventory_Click(object sender, RoutedEventArgs e)
    {
        if (_historyBusy || _closed) return;
        if (_assessmentFile is not { } report)
        {
            HistoryStatus.Text = "No retained inventory. Complete an approved inventory in Scan center first.";
            return;
        }
        try { await SaveHistoryAsync(HistorySummaryFactory.FromInventory(report, DateTimeOffset.Now)); }
        catch (ArgumentException) { HistoryStatus.Text = "The inventory summary is invalid or the system clock changed."; }
    }

    private async void HistorySavePlan_Click(object sender, RoutedEventArgs e)
    {
        if (_historyBusy || _closed) return;
        if (HistoryPlanBox.SelectedValue is not string id || _remediation.Find(id) is not { } plan)
        {
            HistoryStatus.Text = "Approve a review checklist in Guided remediation first.";
            return;
        }
        try { await SaveHistoryAsync(HistorySummaryFactory.FromRemediation(plan, DateTimeOffset.Now)); }
        catch (ArgumentException) { HistoryStatus.Text = "The checklist summary is invalid or the system clock changed."; }
    }

    private IReadOnlyList<HistoryEntry> VisibleHistory()
    {
        if (!_historyLoaded) return Array.Empty<HistoryEntry>();
        HistoryKind? kind = HistoryFilterBox?.SelectedIndex switch
        {
            1 => HistoryKind.Assessment,
            2 => HistoryKind.FileInventory,
            3 => HistoryKind.Remediation,
            _ => null
        };
        return _historyRecords.Where(r => !kind.HasValue || r.Kind == kind.Value).ToArray();
    }

    private void RenderHistory()
    {
        if (HistoryList is null || HistoryTrendEmpty is null) return;
        HistoryAssessmentCount.Text = _historyLoaded ? _historyRecords.Count(r => r.Kind == HistoryKind.Assessment).ToString() : "—";
        HistoryInventoryCount.Text = _historyLoaded ? _historyRecords.Count(r => r.Kind == HistoryKind.FileInventory).ToString() : "—";
        HistoryRemediationCount.Text = _historyLoaded ? _historyRecords.Count(r => r.Kind == HistoryKind.Remediation).ToString() : "—";
        var trends = _historyRecords.Where(r => r.Assessment is not null).Take(8).Reverse().Select(r =>
        {
            var a = r.Assessment!;
            return new HistoryTrendRow(r.SavedAt.LocalDateTime.ToString("g"), a.Findings.Count,
                $"Urgent {a.Urgent} · Review {a.Review} · Context {a.Context} · Usable sources {a.Usable}/6");
        }).ToArray();
        HistoryTrendList.ItemsSource = trends;
        HistoryTrendEmpty.Visibility = trends.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        RenderHistoryFilter();
    }

    private void HistoryFilter_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HistoryList is null || HistoryListCaption is null || HistoryDetailTitle is null) return;
        RenderHistoryFilter();
    }

    private void RenderHistoryFilter()
    {
        Guid? selected = (HistoryList.SelectedItem as HistoryDisplayRow)?.Entry.Id;
        var rows = VisibleHistory().Select(r => new HistoryDisplayRow(r)).ToArray();
        HistoryList.ItemsSource = rows;
        HistoryList.SelectedItem = rows.FirstOrDefault(r => r.Entry.Id == selected) ?? rows.FirstOrDefault();
        HistoryListCaption.Text = _historyLoaded ? $"Showing {rows.Length} of {_historyRecords.Count} valid summaries · newest saved first" : "No database contents loaded.";
        RenderHistoryDetail();
        SetHistoryControls();
    }

    private void HistoryList_SelectionChanged(object sender, SelectionChangedEventArgs e) => RenderHistoryDetail();

    private void RenderHistoryDetail()
    {
        if (HistoryDetailTitle is null || HistoryDetail is null || HistoryDeleteButton is null) return;
        if (HistoryList.SelectedItem is HistoryDisplayRow row)
        {
            HistoryDetailTitle.Text = row.Label;
            HistoryDetail.Text = $"Saved: {row.Entry.SavedAt.LocalDateTime:g}{Environment.NewLine}"
                + $"Observation: {row.Entry.ObservedAt.LocalDateTime:g}{Environment.NewLine}{row.Summary}{Environment.NewLine}"
                + HistoryReportFormatter.Detail(row.Entry) + Environment.NewLine + Environment.NewLine + HistoryReportFormatter.Disclaimer;
        }
        else
        {
            HistoryDetailTitle.Text = "Select a saved summary";
            HistoryDetail.Text = "No saved record selected.";
        }
        SetHistoryControls();
    }

    private async void HistoryDelete_Click(object sender, RoutedEventArgs e)
    {
        if (_historyBusy || HistoryList.SelectedItem is not HistoryDisplayRow row) return;
        if (MessageBox.Show(this, "Remove the selected saved summary from the local database? Exported copies are not deleted.",
                "Remove saved summary", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        await OperateHistoryAsync(store => { store.Remove(row.Entry.Id); return store.Read(); },
            "Removing selected summary…", "Database refreshed after removal.");
    }

    private async void HistoryClear_Click(object sender, RoutedEventArgs e)
    {
        if (_historyBusy || !_historyLoaded) return;
        if (MessageBox.Show(this, "Clear ALL saved summary records from the local database? This cannot be undone in SentinelAI. Exports and backups remain. This does not clear Windows Security history, files, or current session evidence.",
                "Clear saved history", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        await OperateHistoryAsync(store => { store.Clear(); return store.Read(); }, "Clearing saved summaries…", "Local history cleared.");
    }

    private async void HistoryCsv_Click(object sender, RoutedEventArgs e) => await ExportHistoryAsync(false);
    private async void HistoryHtml_Click(object sender, RoutedEventArgs e) => await ExportHistoryAsync(true);

    private async Task ExportHistoryAsync(bool html)
    {
        if (_closed || _historyBusy || !_historyLoaded) return;
        var records = VisibleHistory().ToArray();
        if (records.Length == 0) return;
        var dialog = new SaveFileDialog
        {
            FileName = $"SentinelAI-history-{DateTime.Now:yyyyMMdd-HHmmss}",
            Filter = html ? "HTML report (*.html)|*.html" : "CSV report (*.csv)|*.csv",
            DefaultExt = html ? ".html" : ".csv",
            AddExtension = true, OverwritePrompt = true
        };
        if (dialog.ShowDialog(this) != true) return;
        // Prevent accidentally overwriting the SQLite store or exporting in an unrelated format.
        string expected = html ? ".html" : ".csv";
        if (!string.Equals(FilePath.GetExtension(dialog.FileName), expected, StringComparison.OrdinalIgnoreCase))
        {
            HistoryStatus.Text = "Choose the report's specified extension.";
            return;
        }
        string destination = dialog.FileName;
        _historyBusy = true;
        SetHistoryControls();
        HistoryStatus.Text = $"Exporting {records.Length} filtered summaries…";
        try
        {
            await Task.Run(() => File.WriteAllText(destination,
                html ? HistoryReportFormatter.Html(records) : HistoryReportFormatter.Csv(records),
                new System.Text.UTF8Encoding(!html)));
            if (!_closed) HistoryStatus.Text = $"Exported {records.Length} filtered summary records. Review the saved file before sharing.";
        }
        catch (Exception ex)
        {
            if (!_closed) HistoryStatus.Text = $"Export failed ({ex.GetType().Name}). Check file location and access.";
        }
        finally
        {
            _historyBusy = false;
            if (!_closed) SetHistoryControls();
        }
    }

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
            {
                _assessmentHealth = snapshot;
                ObserveResourceNotices(snapshot);
                if (!_monitorSession.BackgroundActive) RenderSnapshot(snapshot);
            }
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception ex)
        {
            _resetBaselines = true;
            if (!_closed && !_paused && generation == _generation)
            {
                _assessmentHealth = null;
                _resourceNotices.ResetContinuity();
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
        _assessmentHealth = sample;
        MonitoringStatus.Text = $"Live · refreshes every {_monitorSession.Interval.TotalSeconds:0} seconds";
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
