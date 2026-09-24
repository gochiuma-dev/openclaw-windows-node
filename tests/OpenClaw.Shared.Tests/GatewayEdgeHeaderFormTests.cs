using OpenClaw.Shared;
using Xunit;

namespace OpenClaw.Shared.Tests;

public class GatewayEdgeHeaderFormTests
{
    private const string IdHeader = GatewayEdgeHeaders.CloudflareAccessClientIdHeader;
    private const string SecretHeader = GatewayEdgeHeaders.CloudflareAccessClientSecretHeader;

    [Fact]
    public void CloudflareShortcut_ExpandsToTheTwoServiceTokenHeaders()
    {
        var result = GatewayEdgeHeaderForm.BuildEdits(
            new GatewayEdgeHeaderFormInput(CloudflareClientId: "id.access", CloudflareClientSecret: "secret"),
            storedNames: null);

        var merged = GatewayEdgeHeaders.Merge(null, result.Edits);
        Assert.Null(result.Error);
        Assert.Equal("id.access", merged[IdHeader]);
        Assert.Equal("secret", merged[SecretHeader]);
    }

    [Fact]
    public void UntouchedForm_ReturnsNullSoTheStoredSetIsKeptAsIs()
    {
        var result = GatewayEdgeHeaderForm.BuildEdits(new GatewayEdgeHeaderFormInput(), [IdHeader, SecretHeader]);

        Assert.Null(result.Error);
        Assert.Null(result.Edits);
    }

    [Fact]
    public void RotatingOnlyTheSecret_LeavesTheStoredClientIdInPlace()
    {
        var stored = new Dictionary<string, string> { [IdHeader] = "stored-id", [SecretHeader] = "stored-secret" };

        var result = GatewayEdgeHeaderForm.BuildEdits(
            new GatewayEdgeHeaderFormInput(CloudflareClientSecret: "rotated"),
            stored.Keys);
        var merged = GatewayEdgeHeaders.Merge(stored, result.Edits);

        Assert.Equal("stored-id", merged[IdHeader]);
        Assert.Equal("rotated", merged[SecretHeader]);
    }

    [Fact]
    public void RemoveSaved_ClearsEveryStoredHeaderBeforeApplyingTypedOnes()
    {
        var stored = new Dictionary<string, string> { [IdHeader] = "id", [SecretHeader] = "secret", ["X-Old"] = "old" };

        var result = GatewayEdgeHeaderForm.BuildEdits(
            new GatewayEdgeHeaderFormInput(CustomHeaderName: "X-New", CustomHeaderValue: "new", RemoveSavedHeaders: true),
            stored.Keys);
        var merged = GatewayEdgeHeaders.Merge(stored, result.Edits);

        Assert.Equal(["X-New"], merged.Keys);
    }

    [Fact]
    public void RemoveSavedWithNothingTyped_StillProducesAnEditSoTheClearIsSaved()
    {
        var result = GatewayEdgeHeaderForm.BuildEdits(
            new GatewayEdgeHeaderFormInput(RemoveSavedHeaders: true),
            [IdHeader]);

        Assert.NotNull(result.Edits);
        Assert.Empty(GatewayEdgeHeaders.Merge(new Dictionary<string, string> { [IdHeader] = "id" }, result.Edits));
    }

    [Theory]
    [InlineData("Host", "value", "managed by the connection")]
    [InlineData("Bad Name", "value", "not a valid header name")]
    [InlineData("", "value", "Enter a header name")]
    [InlineData("X-Proxy-Secret", "", "Enter a value")]
    public void InvalidCustomHeader_IsReportedInsteadOfSilentlyDropped(string name, string value, string expected)
    {
        var result = GatewayEdgeHeaderForm.BuildEdits(
            new GatewayEdgeHeaderFormInput(CustomHeaderName: name, CustomHeaderValue: value),
            storedNames: null);

        Assert.Null(result.Edits);
        Assert.Contains(expected, result.Error);
        Assert.DoesNotContain("—", result.Error);
    }

    [Fact]
    public void NonAsciiSecret_IsRejectedBeforeItCanBreakEveryReconnect()
    {
        var result = GatewayEdgeHeaderForm.BuildEdits(
            new GatewayEdgeHeaderFormInput(CloudflareClientSecret: "café"),
            storedNames: null);

        Assert.Null(result.Edits);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public void DescribeStored_ListsNamesAndNeverValues()
    {
        var caption = GatewayEdgeHeaderForm.DescribeStored(
            new Dictionary<string, string> { [SecretHeader] = "super-secret", [IdHeader] = "the-id" });

        Assert.Contains(IdHeader, caption);
        Assert.Contains(SecretHeader, caption);
        Assert.DoesNotContain("super-secret", caption);
        Assert.DoesNotContain("the-id", caption);
        Assert.DoesNotContain("—", caption);
    }

    [Fact]
    public void FormInput_ToString_RedactsEverySecretField()
    {
        var printed = new GatewayEdgeHeaderFormInput("the-id", "the-secret", "X-Name", "the-value").ToString();

        Assert.DoesNotContain("the-id", printed);
        Assert.DoesNotContain("the-secret", printed);
        Assert.DoesNotContain("the-value", printed);
    }
}
