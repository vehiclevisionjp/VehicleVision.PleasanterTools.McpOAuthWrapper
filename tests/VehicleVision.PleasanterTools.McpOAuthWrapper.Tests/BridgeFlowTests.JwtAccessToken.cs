using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// アクセストークンの形式（#429）の試験。失効・更新・キー変更の拒否は、両方の形式で同じことを確かめる。
public sealed partial class BridgeFlowTests
{
    private static Task<HttpResponseMessage> RevokeAsync(HttpClient browser, string token)
        => browser.PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["client_id"] = "test-client", ["token"] = token }));

    private static Task<HttpResponseMessage> RefreshGrantAsync(HttpClient browser, string refreshToken)
        => browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = refreshToken }));

    private static BridgeFactory FormatFactory(string format) => new(configure: o => o.AccessTokenFormat = format);

    [Fact]
    public async Task 既定のアクセストークンは中身のない不透明な文字列()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.DoesNotContain(".", tokens.AccessToken);
    }

    [Fact]
    public async Task Jwtは公開鍵で署名を検証でき指紋とキーを平文で含まない()
    {
        using var factory = FormatFactory("Jwt");
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var jwt = new JsonWebToken(tokens.AccessToken);
        Assert.Equal("RS256", jwt.Alg);
        Assert.Equal("at+jwt", jwt.Typ);
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
        Assert.DoesNotContain("original-key", payload);
        Assert.DoesNotContain(McpProxy.Stamp("original-key"), payload);
        using var claims = JsonDocument.Parse(payload);
        Assert.False(claims.RootElement.TryGetProperty("api_key_stamp", out _));
        Assert.False(claims.RootElement.TryGetProperty("key_owner_stamp", out _));
        Assert.Equal("1", claims.RootElement.GetProperty("user_id").GetString());
        Assert.Equal("http://localhost/mcp", jwt.Audiences.Single());

        var keys = new JsonWebKeySet(await browser.GetStringAsync("/.well-known/jwks"));
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(tokens.AccessToken, new TokenValidationParameters
        { ValidIssuer = "http://localhost/", ValidAudience = "http://localhost/mcp", IssuerSigningKeys = keys.GetSigningKeys() });
        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        Assert.Equal(["original-key"], factory.Upstream.Keys);
    }

    [Fact]
    public async Task 改ざんしたJwtと別の鍵で署名したJwtは拒否する()
    {
        using var factory = FormatFactory("Jwt");
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var parts = tokens.AccessToken.Split('.');
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(parts[1])).Replace("\"user_id\":\"1\"", "\"user_id\":\"3\"");
        var tampered = $"{parts[0]}.{Base64UrlEncoder.Encode(payload)}.{parts[2]}";
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(tampered)));
        using var rsa = RSA.Create(2048);
        var data = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        var forged = $"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))}";
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(forged)));
        Assert.Empty(factory.Upstream.Keys);
    }

    [Theory]
    [InlineData("Reference")]
    [InlineData("Jwt")]
    public async Task どちらの形式もアクセストークンの失効は次の要求から効く(string format)
    {
        using var factory = FormatFactory(format);
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        Assert.Equal(HttpStatusCode.OK, (await RevokeAsync(browser, tokens.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
    }

    [Theory]
    [InlineData("Reference")]
    [InlineData("Jwt")]
    public async Task どちらの形式も更新でき使い回した更新トークンは認可ごと拒否する(string format)
    {
        using var factory = FormatFactory(format);
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var response = await RefreshGrantAsync(browser, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var renewed = await response.Content.ReadFromJsonAsync<JsonElement>();
        var access = renewed.GetProperty("access_token").GetString()!;
        Assert.Equal(format == "Jwt", access.Count(c => c == '.') == 2);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(browser, McpRequest(access)));
        // 更新で発行した次の更新トークンも使える（指紋が保たれている）。
        Assert.Equal(HttpStatusCode.OK, (await RefreshGrantAsync(browser, renewed.GetProperty("refresh_token").GetString()!)).StatusCode);
    }

    [Theory]
    [InlineData("Reference", "ApiKey", "replacement-key")]
    [InlineData("Jwt", "ApiKey", "replacement-key")]
    [InlineData("Reference", "Disabled", "1")]
    [InlineData("Jwt", "Disabled", "1")]
    public async Task どちらの形式もキーの変更と無効化でアクセスと更新を拒否する(string format, string column, string value)
    {
        using var factory = FormatFactory(format);
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        factory.ChangeUser(column, value);
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(browser, McpRequest(tokens.AccessToken)));
        Assert.Equal(HttpStatusCode.BadRequest, (await RefreshGrantAsync(browser, tokens.RefreshToken)).StatusCode);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Theory]
    [InlineData("Reference", "Jwt")]
    [InlineData("Jwt", "Reference")]
    public async Task 形式を切り替えても発行済みのトークンは使え失効とキー変更の拒否も効く(string before, string after)
    {
        var root = Path.Combine(Path.GetTempPath(), "mcp-bridge-test-" + Guid.NewGuid().ToString("N"));
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        Tokens kept, revoked;
        using (var first = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o => o.AccessTokenFormat = before))
        using (var browser = first.Browser())
        {
            kept = await AuthorizeAsync(browser);
            revoked = await AuthorizeAsync(browser);
        }

        using var second = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o => o.AccessTokenFormat = after);
        using var secondBrowser = second.Browser();
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(secondBrowser, McpRequest(kept.AccessToken)));
        await RevokeAsync(secondBrowser, revoked.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(secondBrowser, McpRequest(revoked.AccessToken)));
        var response = await RefreshGrantAsync(secondBrowser, kept.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var access = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
        Assert.Equal(after == "Jwt", access.Count(c => c == '.') == 2);
        second.ChangeUser("ApiKey", "replacement-key");
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(secondBrowser, McpRequest(kept.AccessToken)));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(secondBrowser, McpRequest(access)));
    }
}
