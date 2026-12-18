using System.Net;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ブラウザ上の MCP クライアント向けの CORS（#392）。姉妹製品の McpServer と同じ受け入れの観点で確かめる。
public sealed partial class BridgeFlowTests
{
    private const string SpaOrigin = "https://spa.example";

    private static BridgeFactory CorsFactory(bool enableCors, bool dynamicRegistration = false)
        => new(dynamicRegistration: dynamicRegistration, configure: o => { o.AllowedOrigins = [SpaOrigin]; o.EnableCors = enableCors; });

    private static HttpRequestMessage Preflight(string path, string origin, string? requestHeaders = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Options, path);
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        if (requestHeaders is not null)
        {
            request.Headers.Add("Access-Control-Request-Headers", requestHeaders);
        }

        return request;
    }

    private static HttpRequestMessage WithOrigin(HttpRequestMessage request, string origin = SpaOrigin)
    {
        request.Headers.Add("Origin", origin);
        return request;
    }

    private static void AssertNoCorsHeaders(HttpResponseMessage response)
        => Assert.DoesNotContain(response.Headers.Concat(response.Content.Headers),
            header => header.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));

    private static void AssertCorsResponse(HttpResponseMessage response, string origin = SpaOrigin)
    {
        Assert.Equal(origin, response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Contains("Origin", response.Headers.Vary);
        Assert.Equal(CorsSupport.ExposeHeaders, response.Headers.GetValues("Access-Control-Expose-Headers").Single());
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
    }

    private static Task<HttpResponseMessage> CorsRefreshAsync(HttpClient browser, string refreshToken)
        => browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = refreshToken })
        }));

    [Fact]
    public async Task CORSが無効なら許可するOriginでもCORSヘッダーを付けない()
    {
        using var factory = CorsFactory(enableCors: false);
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var mcp = await browser.SendAsync(WithOrigin(McpRequest(tokens.AccessToken)));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        AssertNoCorsHeaders(mcp);
        using var token = await CorsRefreshAsync(browser, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        AssertNoCorsHeaders(token);
        using var metadata = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Get, "/.well-known/oauth-protected-resource")));
        Assert.Equal(HttpStatusCode.OK, metadata.StatusCode);
        AssertNoCorsHeaders(metadata);
        using var preflight = await browser.SendAsync(Preflight("/connect/token", SpaOrigin, "content-type"));
        Assert.NotEqual(HttpStatusCode.NoContent, preflight.StatusCode);
        AssertNoCorsHeaders(preflight);
    }

    [Fact]
    public async Task CORSが有効なら許可するOriginの応答にAllowOriginとVaryを付ける()
    {
        using var factory = CorsFactory(enableCors: true);
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var mcp = await browser.SendAsync(WithOrigin(McpRequest(tokens.AccessToken)));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        AssertCorsResponse(mcp);
        // 401 の WWW-Authenticate も、ブラウザから読めるよう公開する。
        using var unauthorized = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Post, "/mcp") { Content = new StringContent("{}") }));
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        AssertCorsResponse(unauthorized);
        Assert.Contains("oauth-protected-resource", unauthorized.Headers.WwwAuthenticate.ToString());
        using var token = await CorsRefreshAsync(browser, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        AssertCorsResponse(token);
        using var metadata = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Get, "/.well-known/oauth-protected-resource")));
        Assert.Equal(HttpStatusCode.OK, metadata.StatusCode);
        AssertCorsResponse(metadata);
        using var discovery = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration")));
        AssertCorsResponse(discovery);
        // Issuer と同一の Origin は、一覧になくても許可する。
        using var sameOrigin = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Get, "/.well-known/oauth-protected-resource"), "http://localhost"));
        AssertCorsResponse(sameOrigin, "http://localhost");
        // 許可しない Origin からの要求は従来どおり処理するが、CORS のヘッダーは付けない。
        using var other = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Get, "/.well-known/oauth-protected-resource"), "https://evil.example"));
        Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        AssertNoCorsHeaders(other);
    }

    [Theory]
    [InlineData("/mcp")]
    [InlineData("/connect/token")]
    [InlineData("/connect/revoke")]
    [InlineData("/.well-known/oauth-protected-resource")]
    public async Task プリフライトは許可するOriginに204とヘッダー一式を返す(string path)
    {
        using var factory = CorsFactory(enableCors: true);
        using var browser = factory.Browser();
        using var response = await browser.SendAsync(Preflight(path, SpaOrigin, "content-type, X-Evil, authorization,mcp-session-id"));
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(SpaOrigin, response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Contains("Origin", response.Headers.Vary);
        Assert.Equal("GET, POST, DELETE, OPTIONS", response.Headers.GetValues("Access-Control-Allow-Methods").Single());
        Assert.Equal("Authorization, Content-Type, Mcp-Session-Id", response.Headers.GetValues("Access-Control-Allow-Headers").Single());
        Assert.Equal("600", response.Headers.GetValues("Access-Control-Max-Age").Single());
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
    }

    [Theory]
    [InlineData("/mcp")]
    [InlineData("/connect/token")]
    [InlineData("/.well-known/oauth-protected-resource")]
    public async Task プリフライトは許可しないOriginに403でCORSヘッダーを付けない(string path)
    {
        using var factory = CorsFactory(enableCors: true);
        using var browser = factory.Browser();
        using var response = await browser.SendAsync(Preflight(path, "https://evil.example", "authorization"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        AssertNoCorsHeaders(response);
    }

    [Fact]
    public async Task 認可画面とログイン画面にはCORSヘッダーを付けない()
    {
        using var factory = CorsFactory(enableCors: true);
        using var browser = factory.Browser();
        using var authorize = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Get, AuthorizationUrl())));
        Assert.Equal(HttpStatusCode.OK, authorize.StatusCode);
        AssertNoCorsHeaders(authorize);
        using var login = await browser.SendAsync(WithOrigin(new HttpRequestMessage(HttpMethod.Post, "/account/login")
        { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["decision"] = "login" }) }));
        AssertNoCorsHeaders(login);
        foreach (var path in new[] { "/connect/authorize", "/account/login", "/account/consent" })
        {
            using var preflight = await browser.SendAsync(Preflight(path, SpaOrigin, "content-type"));
            Assert.NotEqual(HttpStatusCode.NoContent, preflight.StatusCode);
            AssertNoCorsHeaders(preflight);
        }
    }

    [Fact]
    public async Task プリフライトでもHostがIssuerと違えば400を返す()
    {
        using var factory = CorsFactory(enableCors: true);
        using var browser = factory.Browser();
        using var request = Preflight("/connect/token", SpaOrigin);
        request.Headers.Host = "evil.example";
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        AssertNoCorsHeaders(response);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task 動的登録のエンドポイントは動的登録が有効なときだけCORSの対象にする(bool dynamicRegistration, bool expected)
    {
        using var factory = CorsFactory(enableCors: true, dynamicRegistration);
        using var browser = factory.Browser();
        using var response = await browser.SendAsync(Preflight("/connect/register", SpaOrigin, "content-type"));
        Assert.Equal(expected, response.StatusCode == HttpStatusCode.NoContent);
        Assert.Equal(expected, response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Theory]
    [InlineData("*")]
    [InlineData("")]
    [InlineData(" ")]
    public void AllowedOriginsに全許可や空の値を書くとCORSが有効でも起動しない(string origin)
    {
        using var factory = new BridgeFactory(configure: o => { o.AllowedOrigins = [origin]; o.EnableCors = true; });
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Fact]
    public void ログに出すOriginは制御文字を除く()
    {
        Assert.Equal("https://a.exampleforged", CorsSupport.ForLog("https://a.example\r\nforged\u2028"));
    }
}
