using System.IO.Pipelines;
using System.Net;
using System.Text;
using System.Text.Json;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

public sealed partial class BridgeFlowTests
{
    private const string Vp = "/vp";
    private const string VpResource = "http://localhost/vp/";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ToolSetsは管理者の条件で一覧を絞り拒否したツールを上流へ通さない(bool upstreamUsesSse)
    {
        using var factory = SessionFactory(new FakeVerifier(Alice), configure: options =>
        {
            options.Issuer = VpResource;
            options.AllowIssuerSubPath = true;
            options.McpPath = "/";
            options.EnableSse = false;
            var department = new McpToolSetOptions { Tools = ["GetSiteTemplates", "WriteRecord"] };
            department.AccessRules.Allow.DeptIds = [4];
            var excluded = new McpToolSetOptions { Tools = ["WriteRecord"] };
            excluded.AccessRules.Allow.TenantIds = [1];
            excluded.AccessRules.Deny.GroupManagerIds = [50];
            options.ToolSets = [department, excluded];
        });
        factory.Sql("""
            ALTER TABLE GroupMembers ADD Admin INTEGER DEFAULT 0;
            UPDATE Users SET DeptId = 4 WHERE UserId = 1;
            INSERT INTO Groups (TenantId, GroupId) VALUES (1, 50);
            INSERT INTO GroupMembers (GroupId, DeptId, Admin) VALUES (50, 4, 1);
            """);
        using var browser = SessionBrowser(factory);
        var token = await VpTokenAsync(browser);
        const string result = """{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"GetSiteTemplates"},{"name":"WriteRecord"}],"nextCursor":"next"}}""";
        factory.Upstream.ContentOverride = upstreamUsesSse
            ? EventStream($"data: {result}\n\n")
            : new StringContent(result, System.Text.Encoding.UTF8, "application/json");
        using var list = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""");
        using var listing = await browser.SendAsync(list);
        Assert.Equal(HttpStatusCode.OK, listing.StatusCode);
        using var json = JsonDocument.Parse(await listing.Content.ReadAsStringAsync());
        var response = json.RootElement.GetProperty("result");
        Assert.Equal("GetSiteTemplates", Assert.Single(response.GetProperty("tools").EnumerateArray()).GetProperty("name").GetString());
        Assert.Equal("next", response.GetProperty("nextCursor").GetString());

        using var forbiddenCall = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"WriteRecord"}}""");
        using var denied = await browser.SendAsync(forbiddenCall);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Single(factory.Upstream.Keys);

        using var duplicateName = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"GetSiteTemplates","Name":"WriteRecord"}}""");
        using var badRequest = await browser.SendAsync(duplicateName);
        Assert.Equal(HttpStatusCode.BadRequest, badRequest.StatusCode);
        Assert.Single(factory.Upstream.Keys);

        factory.Upstream.ContentOverride = new StringContent("""{"jsonrpc":"2.0","id":1,"result":{"content":[]}}""",
            System.Text.Encoding.UTF8, "application/json");
        using var allowedCall = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"GetSiteTemplates"}}""");
        using var allowed = await browser.SendAsync(allowedCall);
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        Assert.Equal(2, factory.Upstream.Keys.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(true)]
    [InlineData(false)]
    public async Task VpでPleasanterのログインを再利用し_EnableSseで中継形式を切り替える(bool? enableSse)
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SubFactory(verifier, issuer: VpResource, mcpPath: "/", enableSse: enableSse);
        using var browser = SessionBrowser(factory);
        var token = await VpTokenAsync(browser);
        const string events = ":ready\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n"
            + "data: {\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"wrong\":true}}\n\n"
            + "data: {\"jsonrpc\":\"2.0\",\rdata: \"id\":1,\"result\":{\"tools\":[]}}\r\r";
        factory.Upstream.ContentOverride = EventStream(events);

        using var request = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""");
        request.Headers.Accept.Clear();
        request.Headers.Accept.ParseAdd("application/json");
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var session = Assert.Single(response.Headers.GetValues("Mcp-Session-Id"));
        Assert.NotEqual("upstream-session", session);
        Assert.Equal(["application/json", "text/event-stream"], factory.Upstream.LastAccept);
        Assert.Equal("original-key", Assert.Single(factory.Upstream.Keys));
        Assert.False(factory.Upstream.ReceivedAuthorization);
        Assert.False(factory.Upstream.ReceivedCookie);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal(enableSse == false ? "application/json" : "text/event-stream", response.Content.Headers.ContentType!.MediaType);
        if (enableSse != false)
        {
            Assert.Equal(events, body);
            return;
        }

        using var json = JsonDocument.Parse(body);
        Assert.Equal(1, json.RootElement.GetProperty("id").GetInt32());
        Assert.Equal(JsonValueKind.Array, json.RootElement.GetProperty("result").GetProperty("tools").ValueKind);

        using var get = VpRequest(HttpMethod.Get, token, session: session);
        using var disabled = await browser.SendAsync(get);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, disabled.StatusCode);
        Assert.Equal(["POST", "DELETE"], disabled.Content.Headers.Allow);
        Assert.Single(factory.Upstream.Keys);

        factory.Upstream.ContentOverride = EventStream(":ready\n\n");
        using var notification = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","method":"notifications/initialized"}""", session);
        using var accepted = await browser.SendAsync(notification);
        Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode);
        Assert.Empty(await accepted.Content.ReadAsByteArrayAsync());
        Assert.Equal("upstream-session", factory.Upstream.LastSession);

        factory.Upstream.ContentOverride = new StringContent("");
        using var delete = VpRequest(HttpMethod.Delete, token, session: session);
        using var deleted = await browser.SendAsync(delete);
        Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);
        Assert.Equal(HttpMethod.Delete, factory.Upstream.LastMethod);
        Assert.Equal("upstream-session", factory.Upstream.LastSession);

        verifier.Result = new SessionResult(SessionCheck.Verified, 3, "bob", 1);
        using var otherBrowser = SessionBrowser(factory);
        var otherToken = await VpTokenAsync(otherBrowser, "bob");
        using var foreign = VpRequest(HttpMethod.Delete, otherToken, session: session);
        using var denied = await otherBrowser.SendAsync(foreign);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Equal(3, factory.Upstream.Keys.Count);
    }

    [Theory]
    [InlineData("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}\n\n", HttpStatusCode.OK)]
    [InlineData("data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n", HttpStatusCode.BadGateway)]
    [InlineData("data: {broken}\n\n", HttpStatusCode.BadGateway)]
    [InlineData("data: {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"sampling/createMessage\"}\n\n", HttpStatusCode.BadGateway)]
    public async Task Jsonモードは同じIDのエラーを返し_応答が見つからなければ502にする(string events, HttpStatusCode status)
    {
        using var factory = SubFactory(new FakeVerifier(Alice), issuer: VpResource, mcpPath: "/", enableSse: false);
        using var browser = SessionBrowser(factory);
        var token = await VpTokenAsync(browser);
        factory.Upstream.ContentOverride = EventStream(events);
        using var request = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/call"}""");
        using var response = await browser.SendAsync(request);
        Assert.Equal(status, response.StatusCode);
        if (status == HttpStatusCode.OK)
        {
            Assert.Equal("application/json", response.Content.Headers.ContentType!.MediaType);
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.Equal(-32601, json.RootElement.GetProperty("error").GetProperty("code").GetInt32());
        }
        else
        {
            Assert.False(response.Headers.Contains("Mcp-Session-Id"));
        }
    }

    [Fact]
    public async Task Vpの末尾スラッシュ省略時も発見先と保護は同じで_過大な要求は上流に渡さない()
    {
        using var factory = SubFactory(new FakeVerifier(Alice), issuer: VpResource, mcpPath: "/", enableSse: false);
        using var browser = SessionBrowser(factory);
        using var unauthorized = await browser.GetAsync(Vp);
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        Assert.Contains("http://localhost/vp/.well-known/oauth-protected-resource", unauthorized.Headers.WwwAuthenticate.ToString());
        using var metadata = await browser.GetAsync("/.well-known/oauth-protected-resource/vp/");
        using var resourceMetadata = JsonDocument.Parse(await metadata.Content.ReadAsStringAsync());
        Assert.Equal(VpResource, resourceMetadata.RootElement.GetProperty("resource").GetString());

        using var withToken = await browser.GetAsync(Vp + "?access_token=ignored");
        Assert.Equal(HttpStatusCode.BadRequest, withToken.StatusCode);
        using var origin = new HttpRequestMessage(HttpMethod.Get, Vp);
        origin.Headers.Add("Origin", "https://other.example");
        using var refused = await browser.SendAsync(origin);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);

        var token = await VpTokenAsync(browser);
        using var oversized = VpRequest(HttpMethod.Post, token, new string(' ', McpJsonResponse.MaxRequestBytes + 1));
        using var tooLarge = await browser.SendAsync(oversized);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooLarge.StatusCode);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task Sseの解析は上限とキャンセルで停止する()
    {
        using var id = JsonDocument.Parse("1");
        using var large = new MemoryStream(Encoding.UTF8.GetBytes(new string('X', McpJsonResponse.MaxSseCharacters + 1)));
        Assert.Null(await McpJsonResponse.FindAsync(large, id.RootElement, CancellationToken.None));

        var pipe = new Pipe();
        await using var waiting = pipe.Reader.AsStream();
        using var cancellation = new CancellationTokenSource();
        var pending = McpJsonResponse.FindAsync(waiting, id.RootElement, cancellation.Token);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await pipe.Writer.CompleteAsync();
    }

    [Fact]
    public async Task Jsonモードは上流が最終応答を送らないまま待機期限を過ぎると504を返す()
    {
        using var factory = SubFactory(new FakeVerifier(Alice), issuer: VpResource, mcpPath: "/", enableSse: false);
        using var browser = SessionBrowser(factory);
        var token = await VpTokenAsync(browser);
        var pipe = new Pipe();
        factory.Upstream.ContentOverride = new StreamContent(pipe.Reader.AsStream());
        factory.Upstream.ContentOverride.Headers.ContentType = new("text/event-stream");
        using var request = VpRequest(HttpMethod.Post, token, """{"jsonrpc":"2.0","id":1,"method":"tools/call"}""");
        using var testTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        try
        {
            using var response = await browser.SendAsync(request, testTimeout.Token);
            Assert.Equal(HttpStatusCode.GatewayTimeout, response.StatusCode);
            Assert.False(response.Headers.Contains("Mcp-Session-Id"));
        }
        finally
        {
            await pipe.Writer.CompleteAsync();
        }
    }

    private static async Task<string> VpTokenAsync(HttpClient browser, string loginId = "alice")
    {
        using var start = await browser.GetAsync(SubAuthorizationUrl(Vp, "/"));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var consent = await PageAsync(browser, start.Headers.Location!.OriginalString);
        Assert.Contains(loginId, consent);
        return await SubTokenAsync(browser, consent, false, Vp, "/");
    }

    private static HttpRequestMessage VpRequest(HttpMethod method, string token, string? body = null, string? session = null)
    {
        var request = new HttpRequestMessage(method, Vp + "/");
        request.Headers.Authorization = new("Bearer", token);
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }
        if (session is not null)
        {
            request.Headers.Add("Mcp-Session-Id", session);
        }
        return request;
    }

    private static StringContent EventStream(string events) => new(events, Encoding.UTF8, "text/event-stream");
}
