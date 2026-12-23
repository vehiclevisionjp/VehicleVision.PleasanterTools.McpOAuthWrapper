using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// API キーでの直接接続（#428）の試験。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory DirectFactory(Action<BridgeOptions>? more = null, CapturingLogs? logs = null)
        => new(configure: o =>
        {
            o.DirectApiKey.Enabled = true;
            more?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
            }
        });

    private static HttpRequestMessage KeyRequest(string key)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        { Content = new StringContent("{\"jsonrpc\":\"2.0\",\"id\":1}", Encoding.UTF8, "application/json") };
        request.Headers.Add("X-API-Key", key);
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        return request;
    }

    private static async Task<HttpStatusCode> StatusAsync(HttpClient browser, HttpRequestMessage request)
    {
        using (request)
        using (var response = await browser.SendAsync(request))
        {
            return response.StatusCode;
        }
    }

    [Fact]
    public async Task 直接接続は既定で無効でAPIキーを受け付けない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest("original-key")));
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 直接接続はXApiKeyとBearerを受けて受信した資格情報を上流へそのまま渡さない()
    {
        using var factory = DirectFactory();
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest("bob-key")));
        // 両方あるときは X-API-Key を優先する。
        var both = McpRequest("bob-key");
        both.Headers.Add("X-API-Key", "shared-key");
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, both));
        Assert.Equal(["original-key", "bob-key", "shared-key"], factory.Upstream.Keys);
        Assert.False(factory.Upstream.ReceivedAuthorization);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Jwt")]
    public async Task 直接接続を有効にしてもOAuthのトークンはそのまま使える(string? format)
    {
        using var factory = DirectFactory(o => o.AccessTokenFormat = format ?? "Reference");
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        Assert.Equal(["original-key"], factory.Upstream.Keys);
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2000-01-01 00:00:00")]
    [InlineData("ApiKey", "replacement-key")]
    [InlineData("TenantId", "2")]
    public async Task 直接接続は利用者の状態とキーの変更を次の要求から反映する(string column, string value)
    {
        using var factory = DirectFactory();
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        factory.ChangeUser(column, value);
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Single(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 直接接続にも許可拒否リストを適用する()
    {
        using var factory = DirectFactory(o => o.ConnectionAccess.Deny.UserIds = [1]);
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.Forbidden, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("bob-key")));
        Assert.Equal(["bob-key"], factory.Upstream.Keys);
    }

    [Fact]
    public async Task 直接接続にも利用者ごとの流量制限を適用する()
    {
        using var factory = DirectFactory(o => o.McpRateLimit.PerUserPerWindow = 1);
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(HttpStatusCode.TooManyRequests, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Single(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 直接接続の失敗が上限に達した接続元は正しいキーでも429になる()
    {
        using var factory = DirectFactory(o => o.DirectApiKey.MaxFailedAttemptsPerIp = 3);
        using var browser = factory.Browser();
        // 成功は数えない。
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        }

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, KeyRequest("wrong-" + i)));
        }

        using var request = KeyRequest("original-key");
        using var limited = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(TimeSpan.FromMinutes(15), limited.Headers.RetryAfter?.Delta);
        Assert.Equal(5, factory.Upstream.Keys.Count);
    }

    [Theory]
    [InlineData("Reference")]
    [InlineData("Jwt")]
    public async Task 失効したOAuthのトークンはAPIキーの失敗として数えない(string format)
    {
        using var factory = DirectFactory(o => { o.AccessTokenFormat = format; o.DirectApiKey.MaxFailedAttemptsPerIp = 1; });
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        await RevokeAsync(browser, tokens.AccessToken);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        }

        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
    }

    [Fact]
    public async Task OAuthのMCPセッションは直接接続で使えない()
    {
        using var factory = DirectFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var first = McpRequest(tokens.AccessToken);
        using var response = await browser.SendAsync(first);
        var session = Assert.Single(response.Headers.GetValues("Mcp-Session-Id"));
        var request = KeyRequest("original-key");
        request.Headers.Add("Mcp-Session-Id", session);
        Assert.Equal(HttpStatusCode.Forbidden, await StatusAsync(browser, request));
    }

    [Fact]
    public async Task 直接接続はTraceログでもAPIキーを記録せず監査を残す()
    {
        var logs = new CapturingLogs();
        using var factory = DirectFactory(o => o.DirectApiKey.MaxFailedAttemptsPerIp = 1, logs);
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest("bob-key")));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, KeyRequest("wrong-secret-key-428")));
        Assert.Equal(HttpStatusCode.TooManyRequests, await StatusAsync(browser, KeyRequest("limited-secret-key-428")));
        var text = string.Join("\n", logs.Messages);
        Assert.Contains("方式 direct-api-key、UserId 1、", text);
        Assert.Contains("直接接続の認証に失敗しました", text);
        Assert.Contains("試行回数が上限", text);
        foreach (var secret in new[] { "original-key", "bob-key", "wrong-secret-key-428", "limited-secret-key-428" })
        {
            Assert.DoesNotContain(secret, text);
        }
    }

    [Fact]
    public async Task CORSのXApiKeyは直接接続を有効にしたときだけ許可する()
    {
        foreach (var enabled in new[] { false, true })
        {
            using var factory = new BridgeFactory(configure: o => { o.EnableCors = true; o.DirectApiKey.Enabled = enabled; });
            using var browser = factory.Browser();
            using var request = new HttpRequestMessage(HttpMethod.Options, "/mcp");
            request.Headers.Add("Origin", "http://localhost");
            request.Headers.Add("Access-Control-Request-Method", "POST");
            request.Headers.Add("Access-Control-Request-Headers", "x-api-key, content-type");
            using var response = await browser.SendAsync(request);
            var allowed = string.Join(", ", response.Headers.GetValues("Access-Control-Allow-Headers"));
            Assert.Equal(enabled ? "Content-Type, X-API-Key" : "Content-Type", allowed);
        }
    }

    [Theory]
    [InlineData("limit-low", "MaxFailedAttemptsPerIp")]
    [InlineData("limit-high", "MaxFailedAttemptsPerIp")]
    [InlineData("no-apikey-mode", "LoginModes")]
    [InlineData("totp", "Totp:Enabled")]
    [InlineData("format", "AccessTokenFormat")]
    public void 直接接続とトークン形式の誤った組み合わせは起動を拒否する(string problem, string expected)
    {
        var options = new BridgeOptions { DirectApiKey = { Enabled = true } };
        switch (problem)
        {
            case "limit-low": options.DirectApiKey.MaxFailedAttemptsPerIp = 0; break;
            case "limit-high": options.DirectApiKey.MaxFailedAttemptsPerIp = 1001; break;
            case "no-apikey-mode": options.LoginModes = ["Oidc"]; break;
            case "totp": options.Totp.Enabled = true; break;
            default: options.AccessTokenFormat = "Opaque"; break;
        }

        var error = Assert.Throws<InvalidOperationException>(() =>
        {
            BridgeSetup.ValidateAccessTokenFormat(options);
            BridgeSetup.ValidateDirectApiKey(options);
        });
        Assert.Contains(expected, error.Message);
    }
}
