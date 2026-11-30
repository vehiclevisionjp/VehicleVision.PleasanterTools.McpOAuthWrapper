using Microsoft.AspNetCore.Builder;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// Issuer のサブパス（PathBase）で公開する構成の試験。サブパスはプロキシが保つ場合と、外して届く場合の両方を確認する。
public sealed partial class BridgeFlowTests
{
    private const string Sub = "/wrapper";
    private const string SubIssuer = "http://localhost/wrapper/";

    private static BridgeFactory SubFactory(FakeVerifier? verifier = null, bool both = false, bool dynamicRegistration = true, bool stripped = false) => new(
        issuer: SubIssuer, dynamicRegistration: dynamicRegistration,
        configure: o =>
        {
            o.AllowIssuerSubPath = true;
            if (verifier is not null)
            {
                o.LoginModes = both ? ["ApiKey", "PleasanterSession"] : ["PleasanterSession"];
            }
        },
        configureServices: s =>
        {
            if (stripped)
            {
                s.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter>(_ => new StripPrefixFilter());
            }

            if (verifier is not null)
            {
                s.RemoveAll<IPleasanterSessionVerifier>();
                s.AddSingleton<IPleasanterSessionVerifier>(verifier);
            }
        });

    // ブラウザーは常にサブパス付きで要求する。stripped のときは、プロキシが接頭辞を外して届ける状況を、ホストの手前で再現する。
    private static string P(string url, bool stripped) => url;

    private sealed class StripPrefixFilter : Microsoft.AspNetCore.Hosting.IStartupFilter
    {
        public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) => app =>
        {
            app.Use((context, continuation) =>
            {
                if (context.Request.Path.StartsWithSegments(Sub, out var rest))
                {
                    context.Request.Path = rest;
                }

                return continuation();
            });
            next(app);
        };
    }

    private static string SubAuthorizationUrl() => "/wrapper/connect/authorize?client_id=test-client&response_type=code&scope=mcp%20offline_access"
        + $"&redirect_uri={Uri.EscapeDataString(Callback)}&state=test-state&resource={Uri.EscapeDataString("http://localhost/wrapper/mcp")}&code_challenge_method=S256&code_challenge="
        + Base64Url(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(Verifier)));

    private static async Task<HttpResponseMessage> SubPostAsync(HttpClient browser, string html, Dictionary<string, string> form, bool stripped)
    {
        form["__RequestVerificationToken"] = Hidden(html, "__RequestVerificationToken");
        form["requestTicket"] = Hidden(html, "requestTicket");
        var action = WebUtility.HtmlDecode(Regex.Match(html, "<form[^>]*method=\"post\"[^>]*action=\"([^\"]+)\"").Groups[1].Value);
        Assert.StartsWith("/wrapper/account/", action);
        return await browser.PostAsync(P(action, stripped), new FormUrlEncodedContent(form));
    }

    // 同意画面から、認可コード・トークン・POST /mcp（上流の MCP）まで通す。
    private static async Task SubFinishAsync(BridgeFactory factory, HttpClient browser, string consent, bool stripped)
    {
        var approval = await SubPostAsync(browser, consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") }, stripped);
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        // 同意後の戻り先は PathBase を含む（承認の Cookie はサブパスに限定されている）。
        Assert.StartsWith("/wrapper/connect/authorize?", approval.Headers.Location!.OriginalString);
        var back = await browser.GetAsync(P(approval.Headers.Location.OriginalString, stripped));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(back.Headers.Location!.Query);
        Assert.Equal("test-state", values["state"]);
        var token = await browser.PostAsync(P("/wrapper/connect/token", stripped), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = "test-client", ["code"] = values["code"].ToString(),
            ["redirect_uri"] = Callback, ["code_verifier"] = Verifier, ["resource"] = "http://localhost/wrapper/mcp"
        }));
        var payload = await token.Content.ReadAsStringAsync();
        Assert.True(token.IsSuccessStatusCode, payload);
        var access = JsonDocument.Parse(payload).RootElement.GetProperty("access_token").GetString()!;
        var request = new HttpRequestMessage(HttpMethod.Post, P("/wrapper/mcp", stripped)) { Content = new StringContent("{\"jsonrpc\":\"2.0\",\"id\":1}", System.Text.Encoding.UTF8, "application/json") };
        request.Headers.Authorization = new("Bearer", access);
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        using var mcp = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Single(factory.Upstream.Keys);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task サブパスでもAPIキーのログインから同意トークンMCP中継まで通りリンクとCookieがサブパスになる(bool stripped)
    {
        using var factory = SubFactory(stripped: stripped);
        using var browser = factory.Browser();
        using var initial = await browser.GetAsync(P(SubAuthorizationUrl(), stripped));
        Assert.Equal(HttpStatusCode.OK, initial.StatusCode);
        var page = await initial.Content.ReadAsStringAsync();
        // 静的ファイル・フォームの送信先・言語の切り替えはサブパスを含む。
        Assert.Matches("href=\"/wrapper/account/assets/app\\.css\\?v=", page);
        Assert.Contains("src=\"/wrapper/account/assets/app.js?v=", page);
        Assert.DoesNotContain("href=\"/account/assets", page);
        Assert.Contains("action=\"/wrapper/account/login?culture=ja\"", page);
        Assert.Contains("href=\"/wrapper/connect/authorize?", page);
        // CSRF 用の Cookie はサブパスに限定する。
        var antiforgery = initial.Headers.GetValues("Set-Cookie").Single(x => x.StartsWith("McpBridge.Antiforgery", StringComparison.Ordinal));
        Assert.Contains("path=/wrapper", antiforgery);
        // 静的ファイルはサブパスで配信する。
        foreach (var link in Regex.Matches(page, "(?:href|src)=\"(/wrapper/account/assets/[^\"]+)\"").Select(m => WebUtility.HtmlDecode(m.Groups[1].Value)).Distinct())
        {
            using var asset = await browser.GetAsync(P(link, stripped));
            Assert.Equal(HttpStatusCode.OK, asset.StatusCode);
        }

        var login = await SubPostAsync(browser, page, new() { ["decision"] = "login", ["apiKey"] = "original-key", ["keyMode"] = "personal" }, stripped);
        var consent = await login.Content.ReadAsStringAsync();
        Assert.Contains("name=\"ticket\"", consent);
        Assert.Contains("action=\"/wrapper/account/consent?culture=ja\"", consent);
        await SubFinishAsync(factory, browser, consent, stripped);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task サブパスでもPleasanterログイン再利用モードの転送と戻り先がサブパスになり同意からMCP中継まで通る(bool stripped)
    {
        var verifier = new FakeVerifier(new SessionResult(SessionCheck.NotLoggedIn));
        using var factory = SubFactory(verifier, stripped: stripped);
        using var browser = SessionBrowser(factory);
        using var start = await browser.GetAsync(P(SubAuthorizationUrl(), stripped));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var landing = start.Headers.Location!.OriginalString;
        Assert.StartsWith("/wrapper/account/pleasanter?culture=ja&requestTicket=", landing);
        // 未ログインは、Pleasanter（ホストのルート）のログインへ、サブパスを含む戻り先で転送する。
        using var toLogin = await browser.GetAsync(P(landing, stripped));
        var login = toLogin.Headers.Location!.OriginalString;
        Assert.StartsWith("/users/login?ReturnUrl=", login);
        var returnUrl = Uri.UnescapeDataString(login["/users/login?ReturnUrl=".Length..]);
        Assert.StartsWith("/wrapper/account/pleasanter?culture=ja&requestTicket=", returnUrl);
        // ログイン後に戻る。
        verifier.Result = Alice;
        var consent = await PageAsync(browser, P(returnUrl, stripped));
        Assert.Contains("alice", consent);
        await SubFinishAsync(factory, browser, consent, stripped);
    }

    [Fact]
    public async Task 両方のモードではPleasanterでログインのフォームの送信先もサブパスになる()
    {
        using var factory = SubFactory(new FakeVerifier(Alice), both: true);
        using var browser = SessionBrowser(factory);
        var page = await PageAsync(browser, SubAuthorizationUrl());
        Assert.Contains("method=\"get\" action=\"/wrapper/account/pleasanter\"", page);
    }

    [Fact]
    public async Task サブパスのメタデータはサブパスを含み_パス挿入形式とサブパス内の両方で辿れる()
    {
        using var factory = SubFactory();
        using var browser = factory.Browser();
        async Task<JsonElement> Json(string url)
        {
            using var response = await browser.GetAsync(url);
            Assert.True(response.StatusCode == HttpStatusCode.OK, url + " " + response.StatusCode);
            return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
        }

        // 認可サーバーのメタデータ: RFC 8414（パス挿入）、OIDC の探索（パス挿入と、サブパスの後ろへの付加）、サブパス内。
        foreach (var url in new[] { "/.well-known/oauth-authorization-server/wrapper", "/.well-known/openid-configuration/wrapper",
                     "/wrapper/.well-known/openid-configuration", "/wrapper/.well-known/oauth-authorization-server" })
        {
            var meta = await Json(url);
            Assert.Equal(SubIssuer, meta.GetProperty("issuer").GetString());
            Assert.Equal(SubIssuer + "connect/authorize", meta.GetProperty("authorization_endpoint").GetString());
            Assert.Equal(SubIssuer + "connect/token", meta.GetProperty("token_endpoint").GetString());
            Assert.Equal(SubIssuer + "connect/register", meta.GetProperty("registration_endpoint").GetString());
        }

        // 保護されたリソースのメタデータ: RFC 9728（パス挿入）とサブパス内。
        foreach (var url in new[] { "/.well-known/oauth-protected-resource/wrapper/mcp", "/wrapper/.well-known/oauth-protected-resource" })
        {
            var meta = await Json(url);
            Assert.Equal("http://localhost/wrapper/mcp", meta.GetProperty("resource").GetString());
            Assert.Equal(SubIssuer, meta.GetProperty("authorization_servers")[0].GetString());
        }

        // 別のサブパスを指す発見用 URL は通さない。
        using var other = await browser.GetAsync("/.well-known/oauth-authorization-server/other");
        Assert.Equal(HttpStatusCode.NotFound, other.StatusCode);
        // /mcp 付きの旧形式はサブパスの中へ転送する。
        using var redirect = await browser.GetAsync("/wrapper/.well-known/oauth-protected-resource/mcp");
        Assert.Equal("/wrapper/.well-known/oauth-protected-resource", redirect.Headers.Location!.OriginalString);
        // 401 の案内はサブパス内のメタデータを指す。
        using var unauthorized = await browser.PostAsync("/wrapper/mcp", new StringContent("{}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        Assert.Contains("resource_metadata=\"http://localhost/wrapper/.well-known/oauth-protected-resource\"",
            string.Join(" ", unauthorized.Headers.WwwAuthenticate.Select(x => x.ToString())));
    }

    [Fact]
    public async Task ルート配置の既定は変わらずメタデータとリンクにサブパスは付かない()
    {
        using var factory = new BridgeFactory(dynamicRegistration: true);
        using var browser = factory.Browser();
        using var response = await browser.GetAsync("/.well-known/openid-configuration");
        var meta = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("http://localhost/", meta.GetProperty("issuer").GetString());
        Assert.Equal("http://localhost/connect/authorize", meta.GetProperty("authorization_endpoint").GetString());
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.Contains("href=\"/account/assets/app.css?v=", page);
        Assert.Contains("action=\"/account/login?culture=ja\"", page);
        // ルート配置では、サブパスの URL は存在しない。
        using var sub = await browser.GetAsync("/wrapper/.well-known/openid-configuration");
        Assert.Equal(HttpStatusCode.NotFound, sub.StatusCode);
    }

    [Theory]
    [InlineData("http://localhost/wrapper/", false)]
    [InlineData("http://localhost/wrapper/", true)]
    [InlineData("http://localhost/a/b/", true)]
    [InlineData("http://localhost/a%2Fb/", true)]
    [InlineData("http://localhost/.hidden/", true)]
    [InlineData("http://localhost/wrap per/", true)]
    public void Issuerのサブパスは明示の許可があり安全なセグメントのときだけ受け付ける(string issuer, bool allow)
    {
        using var factory = new BridgeFactory(issuer: issuer, configure: o => o.AllowIssuerSubPath = allow);
        var accepted = allow && (issuer == "http://localhost/wrapper/" || issuer == "http://localhost/a/b/");
        if (accepted)
        {
            using var browser = factory.Browser();
        }
        else
        {
            Assert.Throws<InvalidOperationException>(() => factory.Browser());
        }
    }
}
