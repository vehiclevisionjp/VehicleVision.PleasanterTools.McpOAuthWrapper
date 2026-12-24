using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// テナントの許可 IP アドレスを、すべてのログインの方式と、ログイン後の要求で確かめる（#450）。
// 接続元は、信頼するプロキシ（10.0.0.9）の X-Forwarded-For で切り替える。
public sealed partial class BridgeFlowTests
{
    private const string ContractProxy = "10.0.0.9";
    private const string InsideIp = "203.0.113.7";
    private const string OutsideIp = "198.51.100.7";

    private static BridgeFactory ContractIpFactory(Action<BridgeOptions>? more = null, string peer = ContractProxy)
    {
        var factory = new BridgeFactory(configure: o =>
        {
            o.TrustedProxyAddresses = [ContractProxy];
            more?.Invoke(o);
            o.DirectApiKey.Enabled = o.UsesApiKeyLogin;
        }, configureServices: s => s.AddTransient<IStartupFilter>(_ => new RemoteAddressFilter(peer)));
        factory.Sql("UPDATE Tenants SET ContractSettings = '{\"AllowIpAddresses\":[\"203.0.113.0/24\"]}'");
        return factory;
    }

    private static HttpClient From(BridgeFactory factory, string address)
    {
        var browser = factory.Browser();
        SetSource(browser, address);
        return browser;
    }

    private static void SetSource(HttpClient browser, string address)
    {
        browser.DefaultRequestHeaders.Remove("X-Forwarded-For");
        browser.DefaultRequestHeaders.Add("X-Forwarded-For", address);
    }

    private static Task<HttpResponseMessage> ContractRefreshAsync(HttpClient client, string refreshToken) =>
        client.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = refreshToken }));

    private static async Task<string> ApiKeyLoginPageAsync(HttpClient browser)
    {
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        using var login = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        return WebUtility.HtmlDecode(await login.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(InsideIp, true)]
    [InlineData(OutsideIp, false)]
    public async Task APIキーのログインは許可IPアドレスの内だけが同意へ進む(string source, bool allowed)
    {
        using var factory = ContractIpFactory();
        using var browser = From(factory, source);
        var page = await ApiKeyLoginPageAsync(browser);
        Assert.Equal(allowed, page.Contains("name=\"ticket\"", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(InsideIp, true)]
    [InlineData(OutsideIp, false)]
    public async Task パスワードのログインも許可IPアドレスを確かめる(string source, bool allowed)
    {
        using var factory = ContractIpFactory(o =>
        {
            o.LoginModes = ["Password"];
            o.PasswordLogin.Provider = "Local";
        });
        using var browser = From(factory, source);
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Equal(allowed, page.Contains("name=\"ticket\"", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(InsideIp, true)]
    [InlineData(OutsideIp, false)]
    public async Task Pleasanterのログイン再利用も許可IPアドレスを確かめる(string source, bool allowed)
    {
        using var factory = SessionFactory(new FakeVerifier(Alice), configure: o => o.TrustedProxyAddresses = [ContractProxy],
            services: s => s.AddTransient<IStartupFilter>(_ => new RemoteAddressFilter(ContractProxy)));
        factory.Sql("UPDATE Tenants SET ContractSettings = '{\"AllowIpAddresses\":[\"203.0.113.0/24\"]}'");
        using var browser = SessionBrowser(factory);
        SetSource(browser, source);
        var page = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.Equal(allowed, page.Contains("name=\"ticket\"", StringComparison.Ordinal));
    }

    [Fact]
    public async Task 範囲の外ではcreateapikeyの確認画面を出さず発行もしない()
    {
        var (factory, creator, _) = CreateKeyFactory();
        using (factory)
        {
            // この構成には接続元がない（どの範囲にも一致しない）。
            factory.Sql("UPDATE Tenants SET ContractSettings = '{\"AllowIpAddresses\":[\"203.0.113.0/24\"]}'");
            using var browser = SessionBrowser(factory);
            var page = await PageAsync(browser, await SessionLandingAsync(browser));
            Assert.DoesNotContain("name=\"createTicket\"", page);
            Assert.Equal(0, creator.Calls);
        }
    }

    [Fact]
    public async Task 同意のあとに範囲の外になったらコードを発行しない()
    {
        using var factory = ContractIpFactory();
        using var browser = From(factory, InsideIp);
        var consent = await ApiKeyLoginPageAsync(browser);
        using var approval = await PostAsync(browser, AuthorizationUrl(), consent,
            new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        SetSource(browser, OutsideIp);
        using var authorize = await browser.GetAsync(approval.Headers.Location);
        var location = authorize.Headers.Location?.OriginalString ?? "";
        Assert.DoesNotContain("code=", location);
    }

    [Theory]
    [InlineData("Reference")]
    [InlineData("Jwt")]
    public async Task 発行済みのトークンもMCPの要求ごとと更新で確かめる(string format)
    {
        using var factory = ContractIpFactory(o => o.AccessTokenFormat = format);
        using var browser = From(factory, InsideIp);
        var tokens = await AuthorizeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest(tokens.AccessToken)));

        SetSource(browser, OutsideIp);
        Assert.Equal(HttpStatusCode.Forbidden, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        using (var rejected = await ContractRefreshAsync(browser, tokens.RefreshToken))
        {
            Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
            var body = JsonDocument.Parse(await rejected.Content.ReadAsStringAsync()).RootElement;
            Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        }

        Assert.Single(factory.Upstream.Keys);
        SetSource(browser, InsideIp);
        using var refreshed = await ContractRefreshAsync(browser, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    [Theory]
    [InlineData(ContractProxy, InsideIp, HttpStatusCode.OK)]
    [InlineData(ContractProxy, OutsideIp, HttpStatusCode.Forbidden)]
    // 利用者が自分で付けた左側の値は使わない（信頼するプロキシが足した右側だけを辿る）。
    [InlineData(ContractProxy, InsideIp + ", " + OutsideIp, HttpStatusCode.Forbidden)]
    // 信頼していない相手の X-Forwarded-For は使わない。
    [InlineData(OutsideIp, InsideIp, HttpStatusCode.Forbidden)]
    public async Task APIキーの直接接続は信頼できる接続元で確かめる(string peer, string forwardedFor, HttpStatusCode expected)
    {
        using var factory = ContractIpFactory(peer: peer);
        using var browser = From(factory, forwardedFor);
        Assert.Equal(expected, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(expected == HttpStatusCode.OK ? 1 : 0, factory.Upstream.Keys.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task 除外する利用者は範囲の外でもログインとMCPを使える(bool passkeySection)
    {
        using var factory = ContractIpFactory(o =>
        {
            (passkeySection ? o.PasskeyLogin.IpRestrictionExcludeMembers : o.IpRestrictionExcludeMembers).Add("User1");
        });
        using var browser = From(factory, OutsideIp);
        var tokens = await AuthorizeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, KeyRequest("original-key")));
        Assert.Equal(HttpStatusCode.Forbidden, await StatusAsync(browser, KeyRequest("bob-key")));
    }

    [Fact]
    public async Task 許可IPアドレスを読めなければ通さず更新トークンは残す()
    {
        using var factory = ContractIpFactory();
        using var browser = From(factory, InsideIp);
        var tokens = await AuthorizeAsync(browser);
        factory.Sql("ALTER TABLE Tenants RENAME COLUMN ContractSettings TO Hidden");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await StatusAsync(browser, KeyRequest("original-key")));
        using (var unavailable = await ContractRefreshAsync(browser, tokens.RefreshToken))
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        }

        Assert.DoesNotContain("name=\"ticket\"", await ApiKeyLoginPageAsync(browser));
        Assert.Empty(factory.Upstream.Keys);

        factory.Sql("ALTER TABLE Tenants RENAME COLUMN Hidden TO ContractSettings");
        using var refreshed = await ContractRefreshAsync(browser, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    [Theory]
    [InlineData(null, HttpStatusCode.OK)]
    [InlineData("User1", HttpStatusCode.OK)]
    [InlineData("User3", HttpStatusCode.Forbidden)]
    public async Task 管理画面も許可IPアドレスを確かめる(string? excluded, HttpStatusCode expected)
    {
        using var factory = SessionFactory(new FakeVerifier(Alice), configure: o =>
        {
            o.Admin = new BridgeAdminOptions { Enabled = true, AllowedUserIds = [1] };
            o.IpRestrictionExcludeMembers = excluded is null ? [] : [excluded];
        });
        if (excluded is not null)
        {
            factory.Sql("UPDATE Tenants SET ContractSettings = '{\"AllowIpAddresses\":[\"203.0.113.0/24\"]}'");
        }

        using var browser = SessionBrowser(factory);
        using var response = await browser.GetAsync("/account/admin");
        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public void 除外する利用者の書き間違いは起動できない()
    {
        using var factory = new BridgeFactory(configure: o => o.IpRestrictionExcludeMembers = ["user1"]);
        var error = Assert.ThrowsAny<Exception>(() => factory.Browser());
        Assert.Contains("IpRestrictionExcludeMembers は", error.ToString());
    }
}
