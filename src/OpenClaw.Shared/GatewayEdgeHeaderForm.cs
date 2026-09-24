namespace OpenClaw.Shared;

/// <summary>
/// Raw values from the "Access headers" section of a gateway form. The Cloudflare fields are a
/// shortcut over the generic mechanism: they expand to the two service-token headers.
/// </summary>
public sealed record GatewayEdgeHeaderFormInput(
    string? CloudflareClientId = null,
    string? CloudflareClientSecret = null,
    string? CustomHeaderName = null,
    string? CustomHeaderValue = null,
    bool RemoveSavedHeaders = false)
{
    /// <summary>Redacts the secret-bearing fields; the default record printer would not.</summary>
    public override string ToString() =>
        $"GatewayEdgeHeaderFormInput {{ CloudflareClientId = {Mask(CloudflareClientId)}, CloudflareClientSecret = {Mask(CloudflareClientSecret)}, CustomHeaderName = {CustomHeaderName}, CustomHeaderValue = {Mask(CustomHeaderValue)}, RemoveSavedHeaders = {RemoveSavedHeaders} }}";

    private static string Mask(string? value) => string.IsNullOrEmpty(value) ? "unset" : "redacted";
}

/// <summary>Result of turning form input into registry edits.</summary>
/// <param name="Edits">
/// Edits to merge over the stored headers, or null when the operator touched nothing and the stored
/// set must be kept as is.
/// </param>
/// <param name="Error">User-facing validation copy when the input cannot be saved.</param>
public sealed record GatewayEdgeHeaderFormResult(
    IReadOnlyList<GatewayEdgeHeaderEdit>? Edits,
    string? Error = null);

/// <summary>
/// Pure projection between the gateway form's Access headers section and the registry's edge
/// headers. The form is write-only for values: it is told which names are stored, never the values,
/// so a saved service token cannot be read back into a text box, a screenshot, or a crash dump.
/// </summary>
public static class GatewayEdgeHeaderForm
{
    /// <summary>
    /// Converts form input into edits. Blank fields keep stored values; typed fields replace them;
    /// <see cref="GatewayEdgeHeaderFormInput.RemoveSavedHeaders"/> clears every stored header before
    /// the typed ones are applied.
    /// </summary>
    public static GatewayEdgeHeaderFormResult BuildEdits(
        GatewayEdgeHeaderFormInput input,
        IEnumerable<string>? storedNames)
    {
        var customName = input.CustomHeaderName?.Trim() ?? "";
        var customValue = input.CustomHeaderValue?.Trim() ?? "";
        if (customName.Length > 0 && !GatewayEdgeHeaders.IsAcceptedName(customName))
        {
            return new(null, GatewayEdgeHeaders.IsReservedName(customName)
                ? $"\"{customName}\" is managed by the connection and cannot be set as an access header."
                : $"\"{customName}\" is not a valid header name. Use letters, digits, and - only.");
        }

        if (customName.Length == 0 && customValue.Length > 0)
            return new(null, "Enter a header name for the custom header value.");

        if (customName.Length > 0 && customValue.Length == 0)
            return new(null, "Enter a value for the custom header.");

        if (!IsPrintableAscii(input.CloudflareClientId) ||
            !IsPrintableAscii(input.CloudflareClientSecret) ||
            !IsPrintableAscii(customValue))
        {
            return new(null, "Access header values can only contain printable ASCII characters.");
        }

        var edits = new List<GatewayEdgeHeaderEdit>();
        if (input.RemoveSavedHeaders)
        {
            foreach (var name in storedNames ?? [])
                edits.Add(new GatewayEdgeHeaderEdit(name, Remove: true));
        }

        AddIfTyped(edits, GatewayEdgeHeaders.CloudflareAccessClientIdHeader, input.CloudflareClientId);
        AddIfTyped(edits, GatewayEdgeHeaders.CloudflareAccessClientSecretHeader, input.CloudflareClientSecret);
        AddIfTyped(edits, customName, customValue);

        return new(edits.Count == 0 && !input.RemoveSavedHeaders ? null : edits);
    }

    /// <summary>
    /// Caption for the section when a gateway is being edited. Names only; values never appear.
    /// </summary>
    public static string DescribeStored(IReadOnlyDictionary<string, string>? stored)
    {
        var names = GatewayEdgeHeaders.Sanitize(stored).Keys.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
        return names.Length == 0
            ? "No access headers are saved for this gateway."
            : $"Saved: {string.Join(", ", names)}. Leave the fields blank to keep them, or type a value to replace one.";
    }

    private static void AddIfTyped(List<GatewayEdgeHeaderEdit> edits, string name, string? value)
    {
        var trimmed = value?.Trim() ?? "";
        if (trimmed.Length > 0)
            edits.Add(new GatewayEdgeHeaderEdit(name, trimmed));
    }

    private static bool IsPrintableAscii(string? value) =>
        (value?.Trim() ?? "").All(character => character is >= ' ' and <= '~');
}
