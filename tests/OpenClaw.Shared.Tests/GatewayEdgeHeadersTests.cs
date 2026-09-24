using System.Net;
using System.Net.Sockets;
using OpenClaw.Shared;
using Xunit;

namespace OpenClaw.Shared.Tests;

public class GatewayEdgeHeadersTests
{
    private const string IdHeader = GatewayEdgeHeaders.CloudflareAccessClientIdHeader;
    private const string SecretHeader = GatewayEdgeHeaders.CloudflareAccessClientSecretHeader;

    [Theory]
    [InlineData("Host")]
    [InlineData("origin")]
    [InlineData("Sec-WebSocket-Key")]
    [InlineData("Connection")]
    [InlineData("Upgrade")]
    [InlineData("Bad Name")]
    [InlineData("X-Emoji-☃")]
    [InlineData("")]
    public void Sanitize_DropsNamesThatCannotTravelAsOneOperatorHeader(string name)
    {
        var headers = GatewayEdgeHeaders.Sanitize(new Dictionary<string, string> { [name] = "value", ["X-Kept"] = "kept" });

        Assert.Equal(["X-Kept"], headers.Keys);
    }

    [Fact]
    public void Sanitize_DropsBlankAndNonAsciiValuesAndTrimsTheRest()
    {
        var headers = GatewayEdgeHeaders.Sanitize(new Dictionary<string, string>
        {
            ["X-Blank"] = "   ",
            ["X-NonAscii"] = "café",
            ["X-Control"] = "line\nbreak",
            [IdHeader] = "  pasted-id\t",
        });

        Assert.Equal("pasted-id", Assert.Single(headers).Value);
    }

    [Fact]
    public void Sanitize_IsCaseInsensitiveSoAHeaderIsFoundHoweverItWasTyped()
    {
        var headers = GatewayEdgeHeaders.Sanitize(new Dictionary<string, string> { [IdHeader] = "id" });

        Assert.Equal("id", headers["cf-access-client-id"]);
    }

    [Fact]
    public void Merge_BlankValueKeepsTheStoredSecretSoTheFormNeverReadsItBack()
    {
        var merged = GatewayEdgeHeaders.Merge(
            new Dictionary<string, string> { [IdHeader] = "stored-id", [SecretHeader] = "stored-secret" },
            [new GatewayEdgeHeaderEdit(SecretHeader, "rotated"), new GatewayEdgeHeaderEdit(IdHeader, "  ")]);

        Assert.Equal("stored-id", merged[IdHeader]);
        Assert.Equal("rotated", merged[SecretHeader]);
    }

    [Fact]
    public void Merge_RemoveClearsAHeaderWhateverCaseItWasStoredIn()
    {
        var merged = GatewayEdgeHeaders.Merge(
            new Dictionary<string, string> { [IdHeader] = "id", ["X-Keep"] = "keep" },
            [new GatewayEdgeHeaderEdit("cf-access-client-id", Remove: true)]);

        Assert.Equal(["X-Keep"], merged.Keys);
    }

    [Fact]
    public void Merge_RetypingANameInAnotherCaseReplacesInsteadOfDuplicating()
    {
        var merged = GatewayEdgeHeaders.Merge(
            new Dictionary<string, string> { ["cf-access-client-id"] = "old" },
            [new GatewayEdgeHeaderEdit(IdHeader, "new")]);

        var entry = Assert.Single(merged);
        Assert.Equal(IdHeader, entry.Key);
        Assert.Equal("new", entry.Value);
    }

    [Theory]
    [InlineData("wss://gateway.example.com", true)]
    [InlineData("https://gateway.example.com/media", true)]
    [InlineData("ws://gateway.example.com", false)]
    [InlineData("ws://localhost:18789", false)]
    [InlineData("http://192.168.1.10:18789", false)]
    public void AppliesTo_SendsHeadersOnlyOverEncryptedTransports(string url, bool expected)
    {
        Assert.Equal(expected, GatewayEdgeHeaders.AppliesTo(new Uri(url)));
    }

    [Theory]
    [InlineData("wss://gateway.example.com", "wss://GATEWAY.example.com/path", true)]
    [InlineData("wss://gateway.example.com", "https://gateway.example.com", true)]
    [InlineData("wss://gateway.example.com", "wss://other.example.com", false)]
    [InlineData("wss://gateway.example.com", "wss://gateway.example.com:8443", false)]
    [InlineData("wss://gateway.example.com", null, false)]
    public void SameEdgeRealm_FollowsHostAndPort(string left, string? right, bool expected)
    {
        Assert.Equal(expected, GatewayEdgeHeaders.SameEdgeRealm(left, right));
    }

    [Fact]
    public void Edit_ToString_NeverPrintsTheValue()
    {
        var printed = new GatewayEdgeHeaderEdit(SecretHeader, "super-secret").ToString();

        Assert.DoesNotContain("super-secret", printed);
        Assert.Contains(SecretHeader, printed);
    }

    [Theory]
    [InlineData(302, false, "HTTP 302", "Cloudflare Access")]
    [InlineData(302, true, "even though access headers were sent", "HTTP 302")]
    [InlineData(403, false, "requires authentication", "HTTP 403")]
    [InlineData(403, true, "rejected the access headers", "expired")]
    [InlineData(407, false, "HTTP proxy on this network", "HTTP 407")]
    public void RejectionMessage_NamesTheEdgeAndSeparatesMissingFromWrongHeaders(
        int status, bool sent, string expectedA, string expectedB)
    {
        var message = new GatewayEdgeRejectedException(status, sent, new Exception("inner")).Message;

        Assert.Contains(expectedA, message);
        Assert.Contains(expectedB, message);
        Assert.DoesNotContain("—", message);
    }

    [Theory]
    [InlineData(301, true)]
    [InlineData(302, true)]
    [InlineData(401, true)]
    [InlineData(403, true)]
    [InlineData(407, true)]
    [InlineData(404, false)]
    [InlineData(502, false)]
    [InlineData(0, false)]
    public void IsEdgeRejectionStatus_LeavesServerErrorsToTheExistingClassifier(int status, bool expected)
    {
        Assert.Equal(expected, GatewayEdgeRejectedException.IsEdgeRejectionStatus(status));
    }

    [Fact]
    public void Classifier_RoutesEdgeRejectionsAwayFromTheRepairAuthBucket()
    {
        var message = new GatewayEdgeRejectedException(403, true, new Exception()).ToString();

        Assert.Equal(GatewayErrorKind.EdgeAuth, GatewayErrorClassifier.Classify(message));
        Assert.Equal(GatewayErrorKind.Auth, GatewayErrorClassifier.Classify("401 unauthorized: invalid token"));
    }

    [Theory]
    [InlineData(302)]
    [InlineData(403)]
    public async Task RejectedUpgrade_IsReportedAsEdgeAuth_AndCleartextNeverCarriesTheHeaders(int status)
    {
        using var server = UpgradeRejectingServer.Start(status);
        var identityDir = Path.Combine(Path.GetTempPath(), "openclaw-edge-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(identityDir);
        try
        {
            using var client = new OpenClawGatewayClient(server.Url, "token", identityPath: identityDir)
            {
                EdgeHeaders = new Dictionary<string, string> { [SecretHeader] = "must-not-leak" },
            };
            var failure = new TaskCompletionSource<GatewayErrorKind>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.ConnectionFailure += (_, kind) => failure.TrySetResult(kind);

            await client.ConnectAsync();
            var kind = await failure.Task.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Equal(GatewayErrorKind.EdgeAuth, kind);
            // The redirect must not be followed: following it re-sends every header to the
            // Location, which is how a service token would leak to another host.
            Assert.Equal(1, server.RequestCount);
            // ws:// is plaintext: the service token must not have been offered to it.
            Assert.DoesNotContain(server.ReceivedHeaderNames, name =>
                string.Equals(name, SecretHeader, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            // slopwatch-ignore: SW003 Test cleanup or fixture teardown is best-effort and must not hide the test outcome.
            try { Directory.Delete(identityDir, true); } catch { }
        }
    }

    [Fact]
    public void UpgradeInvoker_KeepsLoopbackOffTheRemoteProxyHandler()
    {
        // The redirect-refusing invoker replaces ClientWebSocketOptions.Proxy, so loopback must get
        // its own proxy-free handler or the first frames (the gateway token) would reach a proxy.
        var loopback = WebSocketClientBase.SelectUpgradeInvoker(new Uri("ws://127.0.0.1:18789/"));
        var loopbackName = WebSocketClientBase.SelectUpgradeInvoker(new Uri("ws://localhost:18789/"));
        var loopbackV6 = WebSocketClientBase.SelectUpgradeInvoker(new Uri("ws://[::1]:18789/"));
        var remote = WebSocketClientBase.SelectUpgradeInvoker(new Uri("wss://gateway.example.com/"));

        Assert.Same(loopback, loopbackName);
        Assert.Same(loopback, loopbackV6);
        Assert.NotSame(loopback, remote);
        Assert.Same(remote, WebSocketClientBase.SelectUpgradeInvoker(new Uri("wss://other.example.net:8443/")));
    }

    [Fact]
    public async Task ServerErrorOnUpgrade_IsNotRewrittenIntoEdgeAdvice()
    {
        using var server = UpgradeRejectingServer.Start(502);
        var identityDir = Path.Combine(Path.GetTempPath(), "openclaw-edge-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(identityDir);
        try
        {
            using var client = new OpenClawGatewayClient(server.Url, "token", identityPath: identityDir);
            var failure = new TaskCompletionSource<GatewayErrorKind>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.ConnectionFailure += (_, kind) => failure.TrySetResult(kind);

            await client.ConnectAsync();

            Assert.NotEqual(GatewayErrorKind.EdgeAuth, await failure.Task.WaitAsync(TimeSpan.FromSeconds(10)));
        }
        finally
        {
            // slopwatch-ignore: SW003 Test cleanup or fixture teardown is best-effort and must not hide the test outcome.
            try { Directory.Delete(identityDir, true); } catch { }
        }
    }

    /// <summary>Answers every WebSocket upgrade with a fixed status, the way an edge proxy does.</summary>
    private sealed class UpgradeRejectingServer : IDisposable
    {
        private readonly HttpListener _listener;
        private readonly int _status;
        private readonly List<string> _headerNames = [];

        private UpgradeRejectingServer(HttpListener listener, int port, int status)
        {
            _listener = listener;
            _status = status;
            Url = $"ws://127.0.0.1:{port}/";
            _ = Task.Run(ServeAsync);
        }

        public string Url { get; }

        public int RequestCount => Volatile.Read(ref _requestCount);

        private int _requestCount;

        public IReadOnlyList<string> ReceivedHeaderNames
        {
            get { lock (_headerNames) return _headerNames.ToArray(); }
        }

        public static UpgradeRejectingServer Start(int status)
        {
            Exception? last = null;
            for (var attempt = 0; attempt < 10; attempt++)
            {
                var port = FreePort();
                var listener = new HttpListener();
                listener.Prefixes.Add($"http://127.0.0.1:{port}/");
                try
                {
                    listener.Start();
                    return new UpgradeRejectingServer(listener, port, status);
                }
                catch (HttpListenerException ex)
                {
                    last = ex;
                    listener.Close();
                }
            }

            throw new InvalidOperationException("Could not bind a loopback HttpListener", last);
        }

        private async Task ServeAsync()
        {
            while (_listener.IsListening)
            {
                HttpListenerContext context;
                try { context = await _listener.GetContextAsync(); }
                catch (Exception) when (!_listener.IsListening) { return; }
                catch (HttpListenerException) { return; }

                Interlocked.Increment(ref _requestCount);
                lock (_headerNames)
                    _headerNames.AddRange(context.Request.Headers.AllKeys.OfType<string>());
                context.Response.StatusCode = _status;
                // Loopback, so a client that wrongly followed the redirect would be caught by the
                // request count instead of reaching the network.
                if (_status is >= 300 and < 400)
                    context.Response.RedirectLocation = Url.Replace("ws://", "http://") + "cdn-cgi/access/login";
                context.Response.Close();
            }
        }

        private static int FreePort()
        {
            using var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            return ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        public void Dispose()
        {
            // slopwatch-ignore: SW003 Test cleanup or fixture teardown is best-effort and must not hide the test outcome.
            try { _listener.Stop(); _listener.Close(); } catch { }
        }
    }
}
