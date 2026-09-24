using System.Collections.ObjectModel;

namespace OpenClaw.Shared;

/// <summary>
/// One edit to a gateway's stored edge headers. A null or blank <see cref="Value"/> keeps whatever
/// is already stored under <see cref="Name"/>, so an editor never has to read a credential back out
/// of the registry just to save it again. <see cref="Remove"/> is the only way to clear one.
/// </summary>
public sealed record GatewayEdgeHeaderEdit(string Name, string? Value = null, bool Remove = false)
{
    /// <summary>
    /// Records print every field, and edits travel through UI and request objects that can end up in
    /// an exception message or a log line. Report whether a value is present, never the value.
    /// </summary>
    public override string ToString() =>
        $"GatewayEdgeHeaderEdit {{ Name = {Name}, Value = {(string.IsNullOrEmpty(Value) ? "unset" : "redacted")}, Remove = {Remove} }}";
}

/// <summary>
/// Operator-defined HTTP headers that let a gateway connection pass an authenticating edge proxy,
/// such as a Cloudflare Access service token. They are transport credentials for the edge only:
/// they never replace the gateway token, the device token, or pairing approval.
/// </summary>
/// <remarks>
/// Header values are secrets. Callers must not log them, show them, or copy them into diagnostics;
/// only header names are safe to surface.
/// </remarks>
public static class GatewayEdgeHeaders
{
    /// <summary>Cloudflare Access service-token id header.</summary>
    public const string CloudflareAccessClientIdHeader = "CF-Access-Client-Id";

    /// <summary>Cloudflare Access service-token secret header.</summary>
    public const string CloudflareAccessClientSecretHeader = "CF-Access-Client-Secret";

    /// <summary>An empty, case-insensitive header set.</summary>
    public static IReadOnlyDictionary<string, string> Empty { get; } =
        new ReadOnlyDictionary<string, string>(
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

    // Fields the WebSocket upgrade or the HTTP stack owns. An operator value here would corrupt the
    // handshake, duplicate a field the client sets itself (Origin, the Basic credential from URL
    // user info), or be read differently by an intermediary.
    private static readonly HashSet<string> s_reservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "origin",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    };

    private const string ReservedPrefix = "sec-websocket-";
    private const string TokenPunctuation = "!#$%&'*+-.^_`|~";

    /// <summary>True for a name the connection owns and an operator may not set.</summary>
    public static bool IsReservedName(string? name)
    {
        var trimmed = name?.Trim() ?? "";
        return s_reservedNames.Contains(trimmed) ||
            trimmed.StartsWith(ReservedPrefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True when <paramref name="name"/> can travel as a single operator header.</summary>
    public static bool IsAcceptedName(string? name)
    {
        var trimmed = name?.Trim() ?? "";
        return trimmed.Length > 0 && !IsReservedName(trimmed) && trimmed.All(IsTokenCharacter);
    }

    /// <summary>
    /// Drops entries that cannot travel as one well-formed header: blank, reserved, or non-token
    /// names, and blank values or values outside printable ASCII. Dropping instead of throwing keeps
    /// one bad stored entry from wedging every reconnect.
    /// </summary>
    public static IReadOnlyDictionary<string, string> Sanitize(IReadOnlyDictionary<string, string>? headers)
    {
        if (headers is null || headers.Count == 0)
            return Empty;

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (rawName, rawValue) in headers)
        {
            var name = rawName?.Trim() ?? "";
            var value = rawValue?.Trim() ?? "";
            if (!IsAcceptedName(name) || value.Length == 0 || !value.All(IsPrintableAscii))
                continue;

            result[name] = value;
        }

        return result.Count == 0 ? Empty : new ReadOnlyDictionary<string, string>(result);
    }

    /// <summary>
    /// Applies operator edits over a gateway's stored headers. Names match case-insensitively, so a
    /// retyped <c>cf-access-client-id</c> replaces a stored <c>CF-Access-Client-Id</c> instead of
    /// sitting beside it.
    /// </summary>
    public static IReadOnlyDictionary<string, string> Merge(
        IReadOnlyDictionary<string, string>? stored,
        IEnumerable<GatewayEdgeHeaderEdit>? edits)
    {
        var result = new Dictionary<string, string>(Sanitize(stored), StringComparer.OrdinalIgnoreCase);
        foreach (var edit in edits ?? [])
        {
            var name = edit.Name?.Trim() ?? "";
            if (name.Length == 0)
                continue;

            if (edit.Remove)
            {
                result.Remove(name);
                continue;
            }

            var value = edit.Value?.Trim() ?? "";
            // A name typed without a value leaves the stored secret alone; it never clears one.
            if (value.Length == 0)
                continue;

            result.Remove(name);
            result[name] = value;
        }

        return Sanitize(result);
    }

    /// <summary>
    /// Edge headers ride only encrypted transports. A plaintext <c>ws://</c> or <c>http://</c>
    /// endpoint (a LAN host, loopback, or an SSH tunnel's local forward) never receives them, so a
    /// cleartext endpoint cannot be used to collect a service token.
    /// </summary>
    public static bool AppliesTo(Uri? endpoint) =>
        endpoint is not null &&
        (string.Equals(endpoint.Scheme, "wss", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// True when two gateway URLs sit behind the same edge: same host and port. Stored edge headers
    /// may follow an edit only inside that realm; repointing a gateway at another host must never
    /// hand the old proxy's service token to the new one.
    /// </summary>
    public static bool SameEdgeRealm(string? left, string? right)
    {
        if (!Uri.TryCreate(left, UriKind.Absolute, out var leftUri) ||
            !Uri.TryCreate(right, UriKind.Absolute, out var rightUri))
        {
            return false;
        }

        return string.Equals(leftUri.IdnHost, rightUri.IdnHost, StringComparison.OrdinalIgnoreCase) &&
            leftUri.Port == rightUri.Port;
    }

    private static bool IsTokenCharacter(char character) =>
        character is >= '0' and <= '9' or >= 'A' and <= 'Z' or >= 'a' and <= 'z' ||
        TokenPunctuation.Contains(character);

    private static bool IsPrintableAscii(char character) => character is >= ' ' and <= '~';
}

/// <summary>
/// The edge in front of the gateway refused the WebSocket upgrade. Identity-aware proxies answer an
/// unauthenticated upgrade with a redirect to their login page, which the platform otherwise
/// reports only as "status code '302' when status code '101' was expected".
/// </summary>
/// <remarks>
/// The message names the status and whether edge headers were sent. It never carries a header name
/// or value, so it is safe for logs, diagnostics, and the connection strip.
/// </remarks>
public sealed class GatewayEdgeRejectedException : Exception
{
    public GatewayEdgeRejectedException(int statusCode, bool sentEdgeHeaders, Exception innerException)
        : base(BuildMessage(statusCode, sentEdgeHeaders), innerException)
    {
        StatusCode = statusCode;
        SentEdgeHeaders = sentEdgeHeaders;
    }

    /// <summary>HTTP status the edge returned instead of 101 Switching Protocols.</summary>
    public int StatusCode { get; }

    /// <summary>Whether the rejected upgrade carried operator edge headers.</summary>
    public bool SentEdgeHeaders { get; }

    /// <summary>
    /// Statuses that mean an edge proxy stopped the upgrade: a redirect to a login page, or an
    /// explicit authentication rejection. 5xx and other codes stay with the existing classifiers.
    /// </summary>
    public static bool IsEdgeRejectionStatus(int statusCode) =>
        statusCode is >= 300 and <= 399 or 401 or 403 or 407;

    private static string BuildMessage(int statusCode, bool sentEdgeHeaders) =>
        (statusCode, sentEdgeHeaders) switch
        {
            (407, _) =>
                "An HTTP proxy on this network requires authentication (HTTP 407).",
            ( >= 300 and <= 399, true) =>
                $"The edge proxy redirected the connection (HTTP {statusCode}) even though access headers were sent. Check the access header names and values for this gateway.",
            ( >= 300 and <= 399, false) =>
                $"The edge proxy redirected the connection (HTTP {statusCode}). An identity-aware proxy such as Cloudflare Access is probably in front of this gateway. Add its service-token access headers for this gateway.",
            (_, true) =>
                $"The edge proxy rejected the access headers (HTTP {statusCode}). The service token looks wrong, expired, or is not allowed by the proxy policy.",
            _ =>
                $"The edge proxy requires authentication (HTTP {statusCode}). Add its service-token access headers for this gateway.",
        };
}
