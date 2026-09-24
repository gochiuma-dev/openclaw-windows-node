using OpenClaw.Connection;
using OpenClaw.Shared;
using OpenClawTray.Pages;
using OpenClawTray.Services;

namespace OpenClaw.Tray.Tests;

public sealed class GatewayEdgeHeadersTrayTests
{
    private const string SecretHeader = GatewayEdgeHeaders.CloudflareAccessClientSecretHeader;

    private static readonly GatewayRecord Existing = new()
    {
        Id = "gw-1",
        Url = "wss://gateway.example.com",
        SharedGatewayToken = "shared",
        EdgeHeaders = new Dictionary<string, string>
        {
            [GatewayEdgeHeaders.CloudflareAccessClientIdHeader] = "stored-id",
            [SecretHeader] = "stored-secret",
        },
    };

    private static GatewayRecord Build(string url, IReadOnlyList<GatewayEdgeHeaderEdit>? edits) =>
        GatewayDirectConnectService.BuildCandidate(
            new GatewayDirectConnectRequest(url, "shared", null, null, Existing.Id, EdgeHeaderEdits: edits),
            Existing,
            Existing.Id,
            preserveExistingSharedToken: false);

    [Fact]
    public void BuildCandidate_WithoutEdits_KeepsTheStoredHeaders()
    {
        var candidate = Build(Existing.Url, edits: null);

        Assert.Equal("stored-secret", candidate.EdgeHeaders![SecretHeader]);
    }

    [Fact]
    public void BuildCandidate_MergesEditsOverTheStoredHeaders()
    {
        var candidate = Build(Existing.Url, [new GatewayEdgeHeaderEdit(SecretHeader, "rotated")]);

        Assert.Equal("stored-id", candidate.EdgeHeaders![GatewayEdgeHeaders.CloudflareAccessClientIdHeader]);
        Assert.Equal("rotated", candidate.EdgeHeaders[SecretHeader]);
    }

    [Fact]
    public void BuildCandidate_RepointedGateway_NeverInheritsTheOldProxysToken()
    {
        var withoutEdits = Build("wss://other.example.com", edits: null);
        var withEdits = Build("wss://other.example.com", [new GatewayEdgeHeaderEdit("X-New", "new")]);

        Assert.Null(withoutEdits.EdgeHeaders);
        Assert.Equal(["X-New"], withEdits.EdgeHeaders!.Keys);
    }

    [Fact]
    public void EdgeAuthFailure_ProjectsAccessProxyRecoveryInsteadOfTokenRepair()
    {
        var snapshot = new GatewayConnectionSnapshot
        {
            OverallState = OverallConnectionState.Error,
            OperatorState = RoleConnectionState.Error,
            OperatorErrorKind = GatewayErrorKind.EdgeAuth,
            GatewayId = Existing.Id,
            GatewayUrl = Existing.Url,
        };

        var plan = ConnectionPagePlan.Build(snapshot, Existing, self: null, settings: null, savedGatewayCount: 1);

        Assert.Equal(ConnectionPageMode.Recovery, plan.Mode);
        Assert.Equal(RecoveryCategory.EdgeAuth, plan.Recovery);
        Assert.Equal("Blocked by an access proxy", plan.StripHeadline);
        Assert.DoesNotContain("—", plan.StripHeadline);
    }
}
