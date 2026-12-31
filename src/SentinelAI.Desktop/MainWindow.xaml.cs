using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SentinelAI.Desktop;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        SelectPage("Overview");
        RefreshDeviceInfo();
    }

    private void Navigate_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string page })
            SelectPage(page);
    }

    private void OpenScan_Click(object sender, RoutedEventArgs e) => SelectPage("Scan center");
    private void OpenHealth_Click(object sender, RoutedEventArgs e) => SelectPage("Device health");
    private void Refresh_Click(object sender, RoutedEventArgs e) => RefreshDeviceInfo();

    private void SelectPage(string page)
    {
        var (target, subtitle) = page switch
        {
            "Scan center" => (ScanPage, "Review available and planned scan scopes."),
            "Threat center" => (ThreatPage, "Review verified security findings when available."),
            "Device health" => (HealthPage, "Inspect basic, read-only device information."),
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

    private void RefreshDeviceInfo()
    {
        string device = Environment.MachineName;
        string architecture = RuntimeInformation.OSArchitecture.ToString();
        string os = Environment.OSVersion.VersionString;

        OverviewDevice.Text = device;
        OverviewPlatform.Text = $"{os} · {architecture} · {Environment.ProcessorCount} logical processors";
        HealthDevice.Text = device;
        HealthOs.Text = os;
        HealthArchitecture.Text = architecture;
        HealthCpu.Text = Environment.ProcessorCount.ToString();

        DiskUsage.Visibility = Visibility.Collapsed;
        try
        {
            string? driveRoot = Path.GetPathRoot(Environment.SystemDirectory);
            if (string.IsNullOrEmpty(driveRoot))
            {
                HealthDisk.Text = "System drive information unavailable.";
            }
            else
            {
                var drive = new DriveInfo(driveRoot);
                long total = drive.TotalSize;
                long free = drive.TotalFreeSpace;
                double usedPercent = total > 0
                    ? Math.Clamp((total - free) * 100.0 / total, 0.0, 100.0)
                    : 0.0;

                HealthDisk.Text = $"{drive.Name}  ·  {ToGiB(free):F1} GiB free of {ToGiB(total):F1} GiB";
                if (total > 0)
                {
                    DiskUsage.Value = usedPercent;
                    DiskUsage.Visibility = Visibility.Visible;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            HealthDisk.Text = "System drive information unavailable.";
        }

        HealthTimestamp.Text = $"Last refreshed: {DateTime.Now:g}";
    }

    private static double ToGiB(long bytes) => bytes / 1073741824.0;
}
