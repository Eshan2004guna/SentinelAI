using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

public enum AssistantReplyStatus { Success, NotApproved, InvalidCredential, InvalidRequest, Unauthorized,
    RateLimited, ProviderUnavailable, InvalidResponse, Cancelled, TimedOut }

public sealed record AssistantReply(AssistantReplyStatus Status, string? Answer = null);

/// <summary>One explicit, bounded text request to a fixed HTTPS endpoint. No tools or redirects.</summary>
public sealed class GroqAssistantClient : IDisposable
{
    public static readonly Uri Endpoint = new("https://api.groq.com/openai/v1/chat/completions");
    private const int MaxResponseBytes = 256 * 1024;
    private const int MaxAnswerChars = 12000;
    private readonly HttpClient _http;

    public GroqAssistantClient() : this(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
    }) { }

    // Allows deterministic transport tests without live API calls.
    public GroqAssistantClient(HttpMessageHandler handler) => _http = new HttpClient(handler, true)
    {
        Timeout = Timeout.InfiniteTimeSpan
    };

    public static bool ValidCredential(string? key)
    {
        if (key is null || key.Length < 16 || key.Length > 256 || !key.StartsWith("gsk_", StringComparison.Ordinal))
            return false;
        foreach (char c in key)
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-')) return false;
        return true;
    }

    public async Task<AssistantReply> SendAsync(AssistantRequest request, string apiKey, bool approved,
        CancellationToken cancellationToken = default)
    {
        if (!approved) return new(AssistantReplyStatus.NotApproved);
        if (cancellationToken.IsCancellationRequested) return new(AssistantReplyStatus.Cancelled);
        if (!ValidCredential(apiKey)) return new(AssistantReplyStatus.InvalidCredential);
        if (request is null || !SecurityAssistant.IsSupportedModel(request.Model) || request.Payload.Length > 40000 ||
            request.Payload.Contains(apiKey, StringComparison.Ordinal))
            return new(AssistantReplyStatus.InvalidRequest);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        var ct = deadline.Token;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, Endpoint);
            message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            message.Content = new StringContent(request.Payload, Encoding.UTF8, "application/json");
            using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                return new(AssistantReplyStatus.Unauthorized);
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
                return new(AssistantReplyStatus.RateLimited);
            if (!response.IsSuccessStatusCode)
                return new((int)response.StatusCode >= 500 ? AssistantReplyStatus.ProviderUnavailable : AssistantReplyStatus.InvalidRequest);
            if (response.Content.Headers.ContentLength is > MaxResponseBytes)
                return new(AssistantReplyStatus.InvalidResponse);
            using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var memory = new MemoryStream();
            var buffer = new byte[4096];
            while (true)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
                if (n == 0) break;
                if (memory.Length + n > MaxResponseBytes) return new(AssistantReplyStatus.InvalidResponse);
                memory.Write(buffer, 0, n);
            }
            using var doc = JsonDocument.Parse(memory.ToArray());
            var root = doc.RootElement;
            if (!root.TryGetProperty("choices", out var choices) || choices.ValueKind != JsonValueKind.Array ||
                choices.GetArrayLength() != 1 || !choices[0].TryGetProperty("message", out var reply) ||
                reply.ValueKind != JsonValueKind.Object ||
                !reply.TryGetProperty("content", out var content) || content.ValueKind != JsonValueKind.String)
                return new(AssistantReplyStatus.InvalidResponse);
            if (choices[0].TryGetProperty("finish_reason", out var reason) &&
                (reason.ValueKind != JsonValueKind.String || reason.GetString() != "stop"))
                return new(AssistantReplyStatus.InvalidResponse);
            string? answer = content.GetString();
            if (string.IsNullOrWhiteSpace(answer) || answer.Length > MaxAnswerChars || answer.Contains(apiKey, StringComparison.Ordinal))
                return new(AssistantReplyStatus.InvalidResponse);
            // Plain text only; remove control characters except normal line breaks/tabs.
            var clean = new StringBuilder(answer.Length);
            foreach (char c in answer)
                if (!char.IsControl(c) || c is '\r' or '\n' or '\t') clean.Append(c);
            string rendered = clean.ToString().Trim();
            return rendered.Length > 0 ? new(AssistantReplyStatus.Success, rendered) : new(AssistantReplyStatus.InvalidResponse);
        }
        catch (OperationCanceledException)
        {
            return new(cancellationToken.IsCancellationRequested ? AssistantReplyStatus.Cancelled : AssistantReplyStatus.TimedOut);
        }
        catch (JsonException) { return new(AssistantReplyStatus.InvalidResponse); }
        catch (InvalidOperationException) { return new(AssistantReplyStatus.InvalidResponse); }
        catch (HttpRequestException) { return new(AssistantReplyStatus.ProviderUnavailable); }
        catch (IOException) { return new(AssistantReplyStatus.ProviderUnavailable); }
        // Never expose actual provider error bodies, headers, credentials, or exception text.
    }

    public void Dispose() => _http.Dispose();
}
