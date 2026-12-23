using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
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
                s.AddLogging(b =>
                {
                    b.AddProvider(logs);
                    b.AddFilter(null, LogLevel.Trace);
                    // 設定の区分ごとのレベル（Warning）のほうが強いので、区分も Trace にする。
                    b.AddFilter<CapturingLogs>("Microsoft.AspNetCore", LogLevel.Trace);
                    b.AddFilter<CapturingLogs>("OpenIddict", LogLevel.Trace);
                });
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

    [Fact]
    public async Task 同時の試行が上限を超えても戻したあとは締め出しが残らない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var state = factory.Services.GetRequiredService<IBridgeState>();
        // 全部が確保を終えてから戻す（正しいキーの同時接続と同じ順序）。
        var allowed = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => state.TryAcquireAsync("burst", 5, TimeSpan.FromMinutes(15)).AsTask()));
        Assert.Equal(5, allowed.Count(x => x));
        foreach (var _ in allowed.Where(x => x))
        {
            await state.ReleaseAsync("burst", CancellationToken.None);
        }

        for (var i = 0; i < 5; i++)
        {
            Assert.True(await state.TryAcquireAsync("burst", 5, TimeSpan.FromMinutes(15)));
        }

        Assert.False(await state.TryAcquireAsync("burst", 5, TimeSpan.FromMinutes(15)));
    }

    [Fact]
    public async Task 直接接続の正しいキーの同時接続が上限を超えても締め出さない()
    {
        using var factory = DirectFactory(o => o.DirectApiKey.MaxFailedAttemptsPerIp = 5);
        using var browser = factory.Browser();
        var statuses = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => StatusAsync(browser, KeyRequest("original-key"))));
        Assert.All(statuses, x => Assert.True(x is HttpStatusCode.OK or HttpStatusCode.TooManyRequests, x.ToString()));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
    }

    [Fact]
    public async Task 直接接続でDBの参照に失敗した分は試行回数に数えない()
    {
        var database = new FailingConnectionFactory();
        using var factory = new BridgeFactory(configure: o =>
        {
            o.DirectApiKey.Enabled = true;
            o.DirectApiKey.MaxFailedAttemptsPerIp = 1;
        }, configureServices: s =>
        {
            s.RemoveAll<IPleasanterConnectionFactory>();
            s.AddSingleton<IPleasanterConnectionFactory>(database);
        });
        database.Open = () => factory.UsersConnection();
        using var browser = factory.Browser();
        database.Fail = true;
        for (var i = 0; i < 3; i++)
        {
            // TestServer は未処理の例外を呼び出し元へ投げる。429 ではなく DB の失敗のまま返ること。
            var error = await Record.ExceptionAsync(async () =>
                Assert.Equal(HttpStatusCode.InternalServerError, await StatusAsync(browser, KeyRequest("original-key"))));
            Assert.True(error is null || error.ToString().Contains(FailingConnectionFactory.Message), error?.ToString());
        }

        Assert.Equal(3, database.Failures);
        database.Fail = false;
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
    }

    [Theory]
    [InlineData("Reference")]
    [InlineData("Jwt")]
    public async Task 直接接続でも認可コードと更新トークンはBearerとして使えず失敗にも数えない(string format)
    {
        using var factory = DirectFactory(o => { o.AccessTokenFormat = format; o.DirectApiKey.MaxFailedAttemptsPerIp = 1; });
        using var browser = factory.Browser();
        var code = await GetCodeAsync(browser);
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(code)));
        using var response = await ExchangeAsync(browser, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var refresh = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("refresh_token").GetString()!;
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(refresh)));
        Assert.Empty(factory.Upstream.Keys);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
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
        // フレームワークと OpenIddict の詳細ログも集めたうえで、キーがないことを確かめる。
        Assert.Contains(logs.Levels, x => x.Category.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal) && x.Level <= LogLevel.Debug);
        Assert.Contains(logs.Levels, x => x.Category.StartsWith("OpenIddict", StringComparison.Ordinal) && x.Level <= LogLevel.Debug);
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
    [InlineData("no-apikey-mode", "DirectApiKey:Enabled は、LoginModes")]
    [InlineData("totp", "DirectApiKey:Enabled は Totp:Enabled")]
    [InlineData("format", "AccessTokenFormat は")]
    public void 直接接続とトークン形式の誤った組み合わせは起動を拒否する(string problem, string expected)
    {
        // 検証の関数を直接呼ばず、ホストの起動で拒否されること（配線まで）を確かめる。
        using var factory = DirectFactory(options =>
        {
            switch (problem)
            {
                case "limit-low": options.DirectApiKey.MaxFailedAttemptsPerIp = 0; break;
                case "limit-high": options.DirectApiKey.MaxFailedAttemptsPerIp = 1001; break;
                case "no-apikey-mode": options.LoginModes = ["Oidc"]; break;
                case "totp": options.Totp.Enabled = true; break;
                default: options.AccessTokenFormat = "Opaque"; break;
            }
        });

        var error = Assert.ThrowsAny<Exception>(() => factory.Browser());
        Assert.Contains(expected, error.ToString());
    }

    private sealed class FailingConnectionFactory : IPleasanterConnectionFactory
    {
        public const string Message = "試験用の DB 接続の失敗";
        public Func<System.Data.Common.DbConnection> Open { get; set; } = null!;
        public bool Fail { get; set; }
        public int Failures { get; private set; }

        public System.Data.Common.DbConnection Create()
        {
            if (Fail)
            {
                Failures++;
                throw new InvalidOperationException(Message);
            }

            return Open();
        }
    }
}
