using System.Net;
using System.Net.Http;
using System.Text.Json;
using SentinelAI.Core;
using SentinelAI.Infrastructure;

const string key = "gsk_SYNTHETIC_TEST_ONLY_12345";
var now = DateTimeOffset.UtcNow;
var privateData = @"C:\Users\PrivateUser\secret.exe";
var finding = new AssessmentFinding("defender.active", "Threat center", ReviewPriority.UrgentReview,
    EvidenceKind.ProviderReported, "PRIVATE TITLE", privateData, "192.0.2.42", "PRIVATE RECOMMENDATION", now);
var second = new AssessmentFinding("process.resource", "Process explorer", ReviewPriority.Context,
    EvidenceKind.OperationalContext, "PRIVATE_PROCESS", "PRIVATE_HASH", "PRIVATE", "PRIVATE", now);
var unknown = finding with { Id = "unknown.secret.rule" };
var assessment = new SecurityAssessment(now,
    new[] { new AssessmentCoverageRow("Threat center", EvidenceCoverage.Limited, now, privateData),
        new AssessmentCoverageRow("PRIVATE_MACHINE", EvidenceCoverage.Available, now, "PRIVATE") },
    new[] { finding, second, unknown, finding });
int passed = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    Console.WriteLine("PASS: " + name);
    passed++;
}
bool Reject(Action action)
{
    try { action(); return false; }
    catch (ArgumentException) { return true; }
}
var ctx = SecurityAssistant.Capture(assessment);
Check(ctx.Coverage.Count == 6 && ctx.Coverage.Count(c => c.State == "Missing") == 5, "Fixed six-module coverage and missing data");
Check(ctx.Findings.Count == 2 && ctx.Findings[0].Id == "defender.active", "Known rules only, deduplicated, priority order");
Check(ctx.Coverage.All(c => c.Module != "PRIVATE_MACHINE"), "Unknown module not exported");
Check(SecurityAssistant.HasSelection(ctx, "defender.active") && !SecurityAssistant.HasSelection(ctx, "unknown.secret.rule"), "Only retained supported observations selectable");
string local = SecurityAssistant.ExplainLocal(ctx, "defender.active", AssistantLanguage.English);
Check(local.Contains("Protection history") && local.Contains("not a generative AI response") && !local.Contains("Process resource notices"), "English local explanation scoped and correctly labeled");
string sinhala = SecurityAssistant.ExplainLocal(ctx, "process.resource", AssistantLanguage.Sinhala);
Check(sinhala.Contains("සමහර") && !sinhala.Contains("Protection history"), "Sinhala fixed guidance");
var empty = SecurityAssistant.Capture(new SecurityAssessment(now, Array.Empty<AssessmentCoverageRow>(), Array.Empty<AssessmentFinding>()));
Check(SecurityAssistant.ExplainLocal(empty, SecurityAssistant.Overview, AssistantLanguage.English).Contains("does not establish"), "No evidence is not a safe verdict");
Check(SecurityAssistant.ExplainLocal(ctx, "unknown.secret.rule", AssistantLanguage.English).Contains("no longer present"), "Missing selection explicit");
var prepared = SecurityAssistant.Prepare(assessment, "defender.active", "What should I review?", AssistantLanguage.Sinhala, SecurityAssistant.DefaultModel);
Check(!prepared.Payload.Contains("PRIVATE") && !prepared.Payload.Contains("PrivateUser") &&
    !prepared.Payload.Contains("192.0.2.42") && !prepared.Payload.Contains("unknown.secret.rule"), "Raw local evidence and unknown identifiers excluded from cloud payload");
using (var outer = JsonDocument.Parse(prepared.Payload))
{
    var root = outer.RootElement;
    Check(root.GetProperty("model").GetString() == SecurityAssistant.DefaultModel && !root.TryGetProperty("tools", out _), "Supported model and no execution tools");
    var messages = root.GetProperty("messages");
    using var inner = JsonDocument.Parse(messages[1].GetProperty("content").GetString()!);
    Check(inner.RootElement.GetProperty("language").GetString() == "Sinhala" &&
          inner.RootElement.GetProperty("user_question").GetString() == "What should I review?", "Language and explicit question in request");
    Check(inner.RootElement.GetProperty("selected_observations").GetArrayLength() == 1 && !prepared.Payload.Contains("process.resource"), "Selected finding only");
}
Check(Reject(() => SecurityAssistant.Prepare(assessment, SecurityAssistant.Overview, "", AssistantLanguage.English, SecurityAssistant.DefaultModel)) &&
    Reject(() => SecurityAssistant.Prepare(assessment, SecurityAssistant.Overview, new string('x', 1001), AssistantLanguage.English, SecurityAssistant.DefaultModel)), "Question bounds");
Check(Reject(() => SecurityAssistant.Prepare(assessment, "unknown.secret.rule", "Explain", AssistantLanguage.English, SecurityAssistant.DefaultModel)), "Unknown selection rejected");
Check(Reject(() => SecurityAssistant.Prepare(assessment, SecurityAssistant.Overview, "Explain", AssistantLanguage.English, "unknown-model")), "Unsupported model rejected");
Check(!GroqAssistantClient.ValidCredential("gsk_abc\r\nheader") && GroqAssistantClient.ValidCredential(key), "Credential validation");
const string good = "{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":\"Review the provider.\",\"reasoning\":\"PRIVATE_REASONING\"}}]}";
var transport = new FakeTransport(HttpStatusCode.OK, good);
using (var client = new GroqAssistantClient(transport))
{
    var result = await client.SendAsync(prepared, key, false);
    Check(result.Status == AssistantReplyStatus.NotApproved && transport.Calls == 0, "No consent means no transport");
    result = await client.SendAsync(prepared, "bad", true);
    Check(result.Status == AssistantReplyStatus.InvalidCredential && transport.Calls == 0, "Invalid key means no transport");
    using var cancelled = new CancellationTokenSource();
    cancelled.Cancel();
    result = await client.SendAsync(prepared, key, true, cancelled.Token);
    Check(result.Status == AssistantReplyStatus.Cancelled && transport.Calls == 0, "Pre-cancelled request means no transport");
    var unsafePrompt = SecurityAssistant.Prepare(assessment, SecurityAssistant.Overview, key, AssistantLanguage.English, SecurityAssistant.DefaultModel);
    result = await client.SendAsync(unsafePrompt, key, true);
    Check(result.Status == AssistantReplyStatus.InvalidRequest && transport.Calls == 0, "Key inside prompt blocked");
    result = await client.SendAsync(prepared, key, true);
    Check(result.Status == AssistantReplyStatus.Success && result.Answer == "Review the provider.", "Successful answer only; reasoning omitted");
    Check(transport.Calls == 1 && transport.Body == prepared.Payload, "Exact approved payload transmitted once");
    Check(transport.Uri == GroqAssistantClient.Endpoint && transport.Method == HttpMethod.Post && transport.Auth == "Bearer " + key &&
        !transport.Body!.Contains(key), "Fixed HTTPS endpoint and key only in auth header");
}
async Task<AssistantReply> Fake(HttpStatusCode status, string response)
{
    using var client = new GroqAssistantClient(new FakeTransport(status, response));
    return await client.SendAsync(prepared, key, true);
}
Check((await Fake(HttpStatusCode.Unauthorized, "PRIVATE")).Status == AssistantReplyStatus.Unauthorized, "Authentication failure classified");
var limited = await Fake(HttpStatusCode.TooManyRequests, key);
Check(limited.Status == AssistantReplyStatus.RateLimited && limited.Answer is null, "Rate-limit response not echoed");
Check((await Fake(HttpStatusCode.BadGateway, "error")).Status == AssistantReplyStatus.ProviderUnavailable, "Provider failure classified");
Check((await Fake(HttpStatusCode.Redirect, "error")).Status == AssistantReplyStatus.InvalidRequest, "Redirect response rejected");
Check((await Fake(HttpStatusCode.OK, "{}")).Status == AssistantReplyStatus.InvalidResponse, "Malformed response shape rejected");
Check((await Fake(HttpStatusCode.OK, "{")).Status == AssistantReplyStatus.InvalidResponse, "Broken JSON rejected");
Check((await Fake(HttpStatusCode.OK, new string('x', 270000))).Status == AssistantReplyStatus.InvalidResponse, "Response byte limit");
Check((await Fake(HttpStatusCode.OK, good.Replace("stop", "length"))).Status == AssistantReplyStatus.InvalidResponse, "Truncated model response rejected");
Check((await Fake(HttpStatusCode.OK, good.Replace("Review the provider.", key))).Status == AssistantReplyStatus.InvalidResponse, "Credential echo rejected");
Console.WriteLine($"All {passed} synthetic assistant checks passed. No remote requests were made.");

sealed class FakeTransport(HttpStatusCode status, string response) : HttpMessageHandler
{
    public int Calls { get; private set; }
    public string? Body { get; private set; }
    public Uri? Uri { get; private set; }
    public HttpMethod? Method { get; private set; }
    public string? Auth { get; private set; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        Uri = request.RequestUri;
        Method = request.Method;
        Auth = request.Headers.Authorization?.ToString();
        Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        return new HttpResponseMessage(status) { Content = new StringContent(response) };
    }
}
