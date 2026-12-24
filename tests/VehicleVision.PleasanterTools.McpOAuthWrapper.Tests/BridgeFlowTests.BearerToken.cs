using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 外部の IdP のアクセストークンを /mcp で直接受ける方式（#431）の試験。IdP は試験用の偽の実装。実機は確認していない。
public sealed partial class BridgeFlowTests
{
    private const string BearerAudience = "api://wrapper-test";

    private static BridgeFactory BearerFactory(FakeIdp idp, Action<BridgeOptions>? configure = null, CapturingLogs? logs = null)
        => new(configure: o =>
        {
            o.Clients = [];
            o.AllowedRedirectUris = [];
            o.BearerToken.Enabled = true;
            o.BearerToken.Authority = idp.Authority;
            o.BearerToken.Audience = BearerAudience;
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                AddTraceLogs(s, logs);
            }
        });

    private static async Task<HttpResponseMessage> BearerCallAsync(HttpClient browser, string token)
        => await browser.SendAsync(McpRequest(token));

    [Fact]
    public async Task 外部IdPのアクセストークンでMCPまで届き上流には本人のAPIキーだけを渡す()
    {
        await using var idp = await FakeIdp.StartAsync();
        var logs = new CapturingLogs();
        using var factory = BearerFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var token = idp.CreateAccessToken(BearerAudience);
        using var response = await BearerCallAsync(browser, token);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        Assert.False(factory.Upstream.ReceivedAuthorization);
        // 外部 IdP のトークンの検証は OpenIddict を通らないため、ASP.NET Core の区分だけを確かめる。
        AssertFrameworkDetailCollected(logs, "Microsoft.AspNetCore");
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("方式 bearer-token、UserId 1", logText);
        Assert.DoesNotContain(token, logText);
        Assert.DoesNotContain("original-key", logText);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("expired")]
    [InlineData("signature")]
    [InlineData("symmetric")]
    [InlineData("unsigned")]
    [InlineData("opaque")]
    [InlineData("apikey")]
    public async Task 発行者や宛先や期限や署名の不正なトークンは401で上流へ送らない(string fault)
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = BearerFactory(idp);
        using var browser = factory.Browser();
        var token = fault switch
        {
            "issuer" => idp.CreateAccessToken(BearerAudience, issuer: "https://other.example.test/"),
            "audience" => idp.CreateAccessToken("api://other"),
            "expired" => idp.CreateAccessToken(BearerAudience, expiresInSeconds: -600),
            "signature" => idp.CreateAccessToken(BearerAudience, unpublishedKey: true),
            "symmetric" => idp.CreateAccessToken(BearerAudience, symmetric: true),
            "unsigned" => idp.CreateAccessToken(BearerAudience, unsigned: true),
            "apikey" => "original-key",
            _ => "not-a-jwt"
        };
        using var response = await BearerCallAsync(browser, token);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var challenge = response.Headers.WwwAuthenticate.ToString();
        Assert.Contains("resource_metadata=\"http://localhost/.well-known/oauth-protected-resource\"", challenge);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Theory]
    [InlineData(null, HttpStatusCode.Forbidden)]
    [InlineData("mcp.read", HttpStatusCode.Forbidden)]
    [InlineData("mcp.read mcp.write", HttpStatusCode.OK)]
    public async Task 必須のスコープがそろわないトークンは403にする(string? scope, HttpStatusCode expected)
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = BearerFactory(idp, o => o.BearerToken.RequiredScopes = ["mcp.read", "mcp.write"]);
        using var browser = factory.Browser();
        using var response = await BearerCallAsync(browser,
            idp.CreateAccessToken(BearerAudience, scope is null ? null : new() { ["scp"] = scope }));
        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.Forbidden)
        {
            Assert.Contains("insufficient_scope", response.Headers.WwwAuthenticate.ToString());
            Assert.Empty(factory.Upstream.Keys);
        }
    }

    [Theory]
    [InlineData("Disabled", "1", HttpStatusCode.Unauthorized)]
    [InlineData("Lockout", "1", HttpStatusCode.Unauthorized)]
    [InlineData("LoginExpirationLimit", "2020-01-01 00:00:00", HttpStatusCode.Unauthorized)]
    [InlineData("UserSettings", "{\"DisableApi\":true}", HttpStatusCode.Unauthorized)]
    [InlineData("TenantId", "2", HttpStatusCode.Unauthorized)]
    [InlineData("LoginId", "renamed", HttpStatusCode.Unauthorized)]
    [InlineData("ApiKey", "", HttpStatusCode.Forbidden)]
    public async Task 利用者の状態は要求のたびに確かめる(string column, string value, HttpStatusCode expected)
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = BearerFactory(idp);
        using var browser = factory.Browser();
        var token = idp.CreateAccessToken(BearerAudience);
        using (var first = await BearerCallAsync(browser, token))
        {
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        }

        factory.ChangeUser(column, value);
        using var response = await BearerCallAsync(browser, token);
        Assert.Equal(expected, response.StatusCode);
        Assert.Single(factory.Upstream.Keys);
    }

    [Theory]
    [InlineData("deny")]
    [InlineData("attribute")]
    [InlineData("email")]
    public async Task 許可拒否リストと属性の規則とメールの確認を適用する(string rule)
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = BearerFactory(idp, o =>
        {
            switch (rule)
            {
                case "deny": o.ConnectionAccess.Deny.UserIds = [1]; break;
                case "attribute": o.BearerToken.AttributeAccess.Allow = [new IdpAttributeRule { Attribute = "dept", Values = ["sales"] }]; break;
                case "email": o.BearerToken.ClaimName = "email"; o.BearerToken.Match.StripEmailDomain = true; break;
            }
        });
        using var browser = factory.Browser();
        using var response = await BearerCallAsync(browser, idp.CreateAccessToken(BearerAudience,
            new() { ["dept"] = "dev", ["email"] = "alice@example.com" }));
        Assert.Equal(rule == "deny" ? HttpStatusCode.Forbidden : HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 流量制限は本人ごとに適用する()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = BearerFactory(idp, o =>
        {
            o.McpRateLimit.WindowSeconds = 3600;
            o.McpRateLimit.PerUserPerWindow = 1;
        });
        using var browser = factory.Browser();
        var token = idp.CreateAccessToken(BearerAudience);
        using var first = await BearerCallAsync(browser, token);
        using var second = await BearerCallAsync(browser, token);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task メタデータは外部の認可サーバーを示し組み込みのOAuthの画面は公開しない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = BearerFactory(idp, o => o.BearerToken.Scopes = ["mcp.read"]);
        using var browser = factory.Browser();
        using var metadata = JsonDocument.Parse(await browser.GetStringAsync("/.well-known/oauth-protected-resource"));
        Assert.Equal("http://localhost/mcp", metadata.RootElement.GetProperty("resource").GetString());
        Assert.Equal(idp.Authority, metadata.RootElement.GetProperty("authorization_servers")[0].GetString());
        Assert.Equal("mcp.read", metadata.RootElement.GetProperty("scopes_supported")[0].GetString());
        foreach (var path in new[] { "/connect/authorize", "/connect/register", "/.well-known/openid-configuration", "/account/oidc" })
        {
            using var response = await browser.GetAsync(path);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        }

        using var token = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "x" }));
        Assert.Equal(HttpStatusCode.NotFound, token.StatusCode);
    }

    [Fact]
    public async Task 無効なら外部IdPのトークンは受け付けない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = new BridgeFactory(configure: o =>
        {
            o.BearerToken.Authority = idp.Authority;
            o.BearerToken.Audience = BearerAudience;
        });
        using var browser = factory.Browser();
        using var response = await BearerCallAsync(browser, idp.CreateAccessToken(BearerAudience));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Theory]
    [InlineData("loginmodes")]
    [InlineData("clients")]
    [InlineData("registration")]
    [InlineData("totp")]
    [InlineData("directapikey")]
    [InlineData("authority")]
    [InlineData("audience")]
    [InlineData("scope")]
    public async Task 組み込みOAuthとの併用と設定の不備は起動を拒否する(string fault)
    {
        await using var idp = await FakeIdp.StartAsync();
        var message = StartupError(() => BearerFactory(idp, o =>
        {
            switch (fault)
            {
                case "loginmodes": o.LoginModes = ["ApiKey"]; break;
                case "clients": o.Clients = [new OAuthClient { ClientId = "c", DisplayName = "C", RedirectUris = [Callback] }]; break;
                case "registration": o.AllowDynamicClientRegistration = true; break;
                case "totp": o.Totp.Enabled = true; break;
                case "directapikey": o.DirectApiKey.Enabled = true; break;
                case "authority": o.BearerToken.Authority = "http://idp.example.test/"; break;
                case "audience": o.BearerToken.Audience = ""; break;
                case "scope": o.BearerToken.RequiredScopes = ["a b"]; break;
            }
        }));
        Assert.Contains("BearerToken", message);
    }

    [Fact]
    public void BearerTokenの設定の生の値は未知の項目と型の誤りを弾く()
    {
        static Microsoft.Extensions.Configuration.IConfiguration Config(string key, string value)
            => new Microsoft.Extensions.Configuration.ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { [key] = value }).Build();
        BearerTokenConfigCheck.Validate(Config("BearerToken:Enabled", "true"));
        foreach (var (key, value) in new[]
        {
            ("BearerToken:Audiense", "x"), ("BearerToken:Enabled", "yes"), ("BearerToken:RequiredScopes", "a b"),
            ("BearerToken:Match:Colum", "LoginId"), ("BearerToken:AttributeAccess:Alow:0:Attribute", "x")
        })
        {
            Assert.Throws<InvalidOperationException>(() => BearerTokenConfigCheck.Validate(Config(key, value)));
        }
    }
}
