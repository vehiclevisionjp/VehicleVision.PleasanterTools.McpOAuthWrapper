using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 共通アカウント（SharedApiKeyUserId）の廃止（#301）の試験。
// 設定が残っていれば起動時に拒否し、廃止前に共通アカウントで発行したトークンは更新も MCP 通信も通さない。
public sealed partial class BridgeFlowTests
{
    private static IConfiguration SharedConfig(params (string Key, string? Value)[] items)
        => new ConfigurationBuilder().AddInMemoryCollection(items.Select(i => new KeyValuePair<string, string?>(i.Key, i.Value))).Build();

    [Theory]
    [InlineData("2")]
    [InlineData("0")]
    [InlineData("\"abc\"")]
    public void 共通アカウントの設定が残っていれば起動時に拒否し代わりの方法を示す(string value)
    {
        using var factory = new BridgeFactory(legacySharedSetting: value);
        var ex = Assert.ThrowsAny<Exception>(() => factory.Browser());
        var text = ex.ToString();
        Assert.Contains("SharedApiKeyUserId", text);
        Assert.Contains("廃止", text);
        Assert.Contains("API キーで接続", text);
        Assert.DoesNotContain("abc", ex.Message);
    }

    [Fact]
    public void 古い設定例のnullや空の値は拒否しない()
    {
        using var factory = new BridgeFactory(legacySharedSetting: "null");
        using var browser = factory.Browser();
        SharedApiKeyConfigCheck.Validate(SharedConfig());
        SharedApiKeyConfigCheck.Validate(SharedConfig(("SharedApiKeyUserId", null)));
        SharedApiKeyConfigCheck.Validate(SharedConfig(("SharedApiKeyUserId", "")));
        Assert.Throws<InvalidOperationException>(() => SharedApiKeyConfigCheck.Validate(SharedConfig(("sharedapikeyuserid", "2"))));
    }

    // 試験の中だけで、検証を通ったトークンの key_owner_id を本人以外にして、廃止前に共通アカウントで発行したトークンを再現する。
    private sealed class LegacyTokenMinter
    {
        public bool Enabled { get; set; }
    }

    private sealed class LegacyOwnerTransformation(LegacyTokenMinter minter) : Microsoft.AspNetCore.Authentication.IClaimsTransformation
    {
        public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
        {
            if (minter.Enabled && principal.FindFirst("key_owner_id") is { } owner && principal.Identity is ClaimsIdentity identity)
            {
                identity.RemoveClaim(owner);
                identity.AddClaim(new Claim("key_owner_id", "2"));
            }

            return Task.FromResult(principal);
        }
    }

    [Fact]
    public async Task 共通アカウントで発行済みのトークンは更新を拒否して監査に残しMCP通信も通さない()
    {
        var logs = new CapturingLogs();
        var minter = new LegacyTokenMinter();
        using var factory = new BridgeFactory(configureServices: s =>
        {
            s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Information); });
            s.AddSingleton<Microsoft.AspNetCore.Authentication.IClaimsTransformation>(new LegacyOwnerTransformation(minter));
        });
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using (var ok = McpRequest(tokens.AccessToken))
        {
            Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(ok)).StatusCode);
        }

        minter.Enabled = true;
        factory.Upstream.Keys.Clear();
        using (var proxied = McpRequest(tokens.AccessToken))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await browser.SendAsync(proxied)).StatusCode);
        }

        Assert.Empty(factory.Upstream.Keys);
        var refused = await RefreshAsync(browser, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("invalid_grant", await refused.Content.ReadAsStringAsync());
        Assert.Contains(logs.Messages, m => m.Contains("共通アカウントの廃止") && m.Contains("トークンの更新を拒否") && m.Contains("UserId 1") && m.Contains("KeyOwnerId 2"));
        var logText = string.Join("\n", logs.Messages);
        Assert.DoesNotContain("original-key", logText);
        Assert.DoesNotContain("shared-key", logText);
    }

    [Fact]
    public async Task 本人のトークンは更新もMCP通信も変わらず通る()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var refreshed = await ReadTokensAsync(await RefreshAsync(browser, tokens.RefreshToken));
        using var request = McpRequest(refreshed.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(request)).StatusCode);
        Assert.Equal("original-key", Assert.Single(factory.Upstream.Keys));
    }

    private static Task<HttpResponseMessage> RefreshAsync(HttpClient browser, string refreshToken)
        => browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = refreshToken }));

    private static async Task<Tokens> ReadTokensAsync(HttpResponseMessage response)
    {
        var payload = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, payload);
        var json = System.Text.Json.JsonDocument.Parse(payload).RootElement;
        return new Tokens(json.GetProperty("access_token").GetString()!, json.GetProperty("refresh_token").GetString()!);
    }
}
