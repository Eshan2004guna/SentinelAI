using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;

namespace SentinelAI.Core;

public static class HistoryReportFormatter
{
    public const string Disclaimer = "Saved summaries are historical, scoped observations—not malware counts, verified repairs, or a declaration of device safety. File inventory is not a malware scan.";
    public static string Category(HistoryKind kind) => kind switch
    {
        HistoryKind.Assessment => "Security assessment",
        HistoryKind.FileInventory => "File inventory",
        HistoryKind.Remediation => "Remediation review",
        _ => "Unknown"
    };

    public static string Summary(HistoryEntry row) => row.Kind switch
    {
        HistoryKind.Assessment when row.Assessment is { } a =>
            $"Urgent review {a.Urgent}; review {a.Review}; context {a.Context}; usable sources {a.Usable}/6",
        HistoryKind.FileInventory when row.Inventory is { } i =>
            $"{i.Mode} · {i.Outcome}; {i.Hashed:N0} hashed; {i.WithIndicators:N0} with indicators; {i.Skipped:N0} skipped; {i.Errors:N0} errors",
        HistoryKind.Remediation when row.Remediation is { } r =>
            $"{SecurityAssistant.Rule(r.RuleId)?.Title ?? "Known review"} · {r.ReviewedSteps}/{r.TotalSteps} user-reviewed · " +
            (r.Recheck is { } result ? RecheckLabel(result) : "No follow-up comparison"),
        _ => "No valid summary"
    };
    public static string RecheckLabel(RecheckOutcome result) => result switch
    {
        RecheckOutcome.ChecklistIncomplete => "Checklist incomplete",
        RecheckOutcome.NeedsFreshData => "New snapshot required",
        RecheckOutcome.InconclusiveCoverage => "Inconclusive: limited coverage",
        RecheckOutcome.StillObserved => "Observation still reported",
        RecheckOutcome.DifferentOrUnknownScope => "Inconclusive: scope not comparable",
        RecheckOutcome.NotObservedInNewSnapshot => "Rule not reported in newer snapshot",
        _ => "Unavailable"
    };
    public static string Detail(HistoryEntry row)
    {
        if (!HistorySchema.Valid(row)) return "Invalid summary.";
        return row.Kind switch
        {
            HistoryKind.Assessment when row.Assessment is { } a =>
                "Coverage: " + string.Join("; ", a.Coverage.Select(c => $"{c.Module}: {c.State}")) +
                Environment.NewLine + "Rules: " + (a.Findings.Count == 0 ? "None returned in saved evidence" :
                    string.Join("; ", a.Findings.Select(f => $"{f.Id} ({f.Priority}, {f.Kind})"))),
            HistoryKind.FileInventory when row.Inventory is { } i =>
                $"Examined: {i.Examined:N0}; hashed: {i.Hashed:N0}; bytes read: {i.BytesRead:N0}. No scope paths or fingerprints retained.",
            HistoryKind.Remediation when row.Remediation is { } r =>
                $"Rule: {r.RuleId}; original priority: {r.Priority}. Steps user-reviewed, not verified repairs. " +
                (r.RecheckedAt.HasValue ? $"Comparison saved from {Utc(r.RecheckedAt.Value)}." : "No comparison recorded."),
            _ => "Invalid summary."
        };
    }
    private static string Utc(DateTimeOffset value) => value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    // Protect spreadsheet consumers even if the data source is later extended.
    public static string CsvCell(string? text)
    {
        text ??= "";
        var trimmed = text.TrimStart();
        if (text.Length > 0 && (text[0] is '\t' or '\r' or '\n' ||
            (trimmed.Length > 0 && trimmed[0] is '=' or '+' or '-' or '@')))
            text = "'" + text;
        return "\"" + text.Replace("\"", "\"\"") + "\"";
    }

    private static readonly string[] Headings = { "Saved UTC", "Observation UTC", "Category", "Summary", "Details", "Limitations" };
    private static string[] Cells(HistoryEntry row) => new[] { Utc(row.SavedAt), Utc(row.ObservedAt),
        Category(row.Kind), Summary(row), Detail(row), Disclaimer };

    public static string Csv(IEnumerable<HistoryEntry> records)
    {
        var builder = new StringBuilder();
        builder.Append(string.Join(",", Headings.Select(CsvCell))).Append("\r\n");
        foreach (var row in records.Where(HistorySchema.Valid).Take(HistorySchema.MaxRecords))
            builder.Append(string.Join(",", Cells(row).Select(CsvCell))).Append("\r\n");
        return builder.ToString();
    }

    public static string Html(IEnumerable<HistoryEntry> records)
    {
        string E(string text) => WebUtility.HtmlEncode(text);
        var b = new StringBuilder("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>SentinelAI security history</title>");
        b.Append("<style>body{font-family:system-ui,sans-serif;margin:32px;color:#172a34;background:#f6f8f9}h1{margin-bottom:8px}p{line-height:1.5}table{border-collapse:collapse;width:100%;background:white}th,td{border:1px solid #d5dfe3;padding:10px;text-align:left;vertical-align:top;white-space:pre-wrap;overflow-wrap:anywhere}th{background:#e4eee9}@media print{body{margin:8px}}</style>");
        b.Append("<h1>SentinelAI security history</h1><p>").Append(E(Disclaimer)).Append("</p><table><thead><tr>");
        foreach (var heading in Headings.Take(5)) b.Append("<th>").Append(E(heading)).Append("</th>");
        b.Append("</tr></thead><tbody>");
        foreach (var row in records.Where(HistorySchema.Valid).Take(HistorySchema.MaxRecords))
        {
            b.Append("<tr>");
            foreach (var cell in Cells(row).Take(5)) b.Append("<td>").Append(E(cell)).Append("</td>");
            b.Append("</tr>");
        }
        return b.Append("</tbody></table></html>").ToString();
    }
}
