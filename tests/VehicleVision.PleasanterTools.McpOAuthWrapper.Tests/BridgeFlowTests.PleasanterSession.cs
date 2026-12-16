using Microsoft.AspNetCore.Builder;
using System.Net;
using System.Text.RegularExpressions;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// Pleasanter ログイン再利用モード（同一ドメイン構成）の試験。
public sealed partial class BridgeFlowTests
{
    private const string SessionCookie = ".AspNetCore.Cookies=session-value; Pleasanter_SessionGuid=guid-value; other=1";

    private static SessionResult Alice => new(SessionCheck.Verified, 1, "alice", 1);

    private static BridgeFactory SessionFactory(FakeVerifier verifier, bool both = false, Action<BridgeOptions>? configure = null,
        Action<IServiceCollection>? services = null) => new(configure: o =>
        {
            o.LoginModes = both ? ["ApiKey", "PleasanterSession"] : ["PleasanterSession"];
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            UseFakePleasanter(s, verifier);
            services?.Invoke(s);
        });

    private static HttpClient SessionBrowser(BridgeFactory factory, string? cookie = SessionCookie)
    {
        var browser = factory.Browser();
        if (cookie is not null)
        {
            browser.DefaultRequestHeaders.Add("Cookie", cookie);
        }

        return browser;
    }

    private static async Task<string> SessionLandingAsync(HttpClient browser)
    {
        var start = await browser.GetAsync(AuthorizationUrl());
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var location = start.Headers.Location!.OriginalString;
        Assert.StartsWith("/account/pleasanter?culture=ja&requestTicket=", location);
        return location;
    }

    [Fact]
    public async Task ログイン再利用だけのモードではAPIキーの画面を出さず本人確認へ進みAPIキーのログインを受け付けない()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier);
        using var browser = SessionBrowser(factory);
        var consent = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.DoesNotContain("name=\"apiKey\"", consent);
        // 正しい CSRF トークンと有効な票があっても、API キーのログインは受け付けない。
        using var post = await browser.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "login", ["apiKey"] = "original-key", ["requestTicket"] = Hidden(consent, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(consent, "__RequestVerificationToken")
        }));
        Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
    }

    [Fact]
    public async Task 両方のモードでは画面にAPIキーの入力とPleasanterでのログインの選択が並ぶ()
    {
        using var factory = SessionFactory(new FakeVerifier(Alice), both: true);
        using var browser = SessionBrowser(factory);
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.Contains("name=\"apiKey\"", page);
        Assert.Contains("method=\"get\" action=\"/account/pleasanter\"", page);
        Assert.Contains("name=\"requestTicket\"", page);
    }

    [Fact]
    public async Task ログイン済みならCookieを限定して渡し同意からトークンとMCP中継まで通りAPIキーを返さない()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier);
        using var browser = SessionBrowser(factory);
        var consent = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.Equal(".AspNetCore.Cookies=session-value", verifier.LastCookie);
        Assert.DoesNotContain("original-key", consent);
        Assert.DoesNotContain("session-value", consent);
        Assert.Contains("alice", consent);
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = System.Text.Json.JsonDocument.Parse(await token.Content.ReadAsStringAsync()).RootElement;
        Assert.DoesNotContain("original-key", payload.ToString());
        using var mcp = await browser.SendAsync(McpRequest(payload.GetProperty("access_token").GetString()!));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        // 上流の MCP へ利用者の Cookie は渡さない。
        Assert.False(factory.Upstream.ReceivedCookie);
    }

    [Fact]
    public async Task 未ログインはPleasanterのログインへパスだけの戻り先で転送し戻っても未ログインなら繰り返さない()
    {
        var verifier = new FakeVerifier(new SessionResult(SessionCheck.NotLoggedIn));
        using var factory = SessionFactory(verifier);
        using var browser = SessionBrowser(factory);
        using var first = await browser.GetAsync(await SessionLandingAsync(browser));
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var login = first.Headers.Location!.OriginalString;
        Assert.StartsWith("/users/login?ReturnUrl=", login);
        var returnUrl = Uri.UnescapeDataString(login["/users/login?ReturnUrl=".Length..]);
        Assert.StartsWith("/account/pleasanter?culture=ja&requestTicket=", returnUrl);
        Assert.DoesNotContain("://", returnUrl[..returnUrl.IndexOf('?')]);
        // 戻ってもなお未ログイン（Cookie が届かない構成）。無限に転送せず、案内を表示する。
        using var back = await browser.GetAsync(returnUrl);
        Assert.Equal(HttpStatusCode.OK, back.StatusCode);
        var body = await back.Content.ReadAsStringAsync();
        Assert.Contains("role=\"alert\"", body);
        Assert.DoesNotContain("name=\"ticket\"", body);
    }

    [Fact]
    public async Task Cookieが届かなければPleasanterを呼ばずにログインへ転送する()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier);
        using var browser = SessionBrowser(factory, cookie: "Pleasanter_SessionGuid=only-guid");
        using var response = await browser.GetAsync(await SessionLandingAsync(browser));
        Assert.StartsWith("/users/login?ReturnUrl=", response.Headers.Location!.OriginalString);
        Assert.Equal(0, verifier.Calls);
    }

    [Theory]
    [InlineData(SessionCheck.ApiUnavailable)]
    [InlineData(SessionCheck.Failed)]
    public async Task APIが使えない場合や想定外の応答は区別せず一般的な案内にして同意へ進めない(SessionCheck status)
    {
        using var factory = SessionFactory(new FakeVerifier(new SessionResult(status)));
        using var browser = SessionBrowser(factory);
        using var response = await browser.GetAsync(await SessionLandingAsync(browser));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        Assert.Contains("接続を確認できません。管理者へ連絡してください。", body);
        // 隠しフィールドの値（乱数のトークン）に「403」が偶然含まれ得るので、value 属性を除いて調べる。
        Assert.DoesNotContain("403", System.Text.RegularExpressions.Regex.Replace(body, "value=\"[^\"]*\"", string.Empty));
        Assert.DoesNotContain("name=\"ticket\"", body);
    }

    [Theory]
    [InlineData(2, "alice")]
    [InlineData(1, "mallory")]
    [InlineData(99, "")]
    public async Task 別テナントやUsersと一致しない応答は拒否する(int tenant, string loginId)
    {
        // テナント 2 の応答、LoginId の不一致、Users に存在しない ID。
        var result = tenant == 99 ? new SessionResult(SessionCheck.Verified, 999, "", 1) : new SessionResult(SessionCheck.Verified, 1, loginId, tenant);
        using var factory = SessionFactory(new FakeVerifier(result));
        using var browser = SessionBrowser(factory);
        var body = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains("role=\"alert\"", body);
    }

    [Fact]
    public async Task 無効な利用者とAPIキー未発行の利用者は同意へ進めない()
    {
        using var disabled = SessionFactory(new FakeVerifier(Alice));
        disabled.ChangeUser("Disabled", "1");
        using (var browser = SessionBrowser(disabled))
        {
            Assert.DoesNotContain("name=\"ticket\"", await PageAsync(browser, await SessionLandingAsync(browser)));
        }

        using var missing = SessionFactory(new FakeVerifier(Alice));
        missing.ChangeUser("ApiKey", "");
        using var missingBrowser = SessionBrowser(missing);
        var page = await PageAsync(missingBrowser, await SessionLandingAsync(missingBrowser));
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Contains("API キーがありません", WebUtility.HtmlDecode(page));
    }

    [Fact]
    public async Task 同意の確定時に別人へ切り替わっていたら拒否し同意の使い回しもできない()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier);
        using var browser = SessionBrowser(factory);
        var consent = await PageAsync(browser, await SessionLandingAsync(browser));
        // 確認画面の表示後に、同じブラウザーで別人（bob）としてログインし直した状況。
        verifier.Result = new SessionResult(SessionCheck.Verified, 3, "bob", 1);
        var form = new Dictionary<string, string> { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") };
        using var switched = await PostAsync(browser, AuthorizationUrl(), consent, new(form));
        Assert.Equal(HttpStatusCode.OK, switched.StatusCode);
        Assert.Contains("role=\"alert\"", await switched.Content.ReadAsStringAsync());
        // ログアウトのあと（未ログイン）も同じく拒否される。元の本人へ戻っても、一度拒否した同意は使えない。
        verifier.Result = Alice;
        using var reused = await PostAsync(browser, AuthorizationUrl(), consent, new(form));
        Assert.Equal(HttpStatusCode.Redirect, reused.StatusCode);
        using var final = await browser.GetAsync(reused.Headers.Location);
        Assert.Contains("error=access_denied", final.Headers.Location!.OriginalString);
        Assert.DoesNotContain("code=", final.Headers.Location.OriginalString);
    }

    [Fact]
    public async Task 信頼するプロキシ経由の利用者のIPだけをPleasanterへ渡し既定では渡さない()
    {
        var untrustedVerifier = new FakeVerifier(Alice);
        using var untrusted = SessionFactory(untrustedVerifier);
        using (var browser = SessionBrowser(untrusted))
        {
            await PageAsync(browser, await SessionLandingAsync(browser));
            Assert.Null(untrustedVerifier.LastIp);
        }

        var verifier = new FakeVerifier(Alice);
        using var trusted = SessionFactory(verifier, configure: o => o.TrustedProxyAddresses = ["10.0.0.9"],
            services: s => s.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter>(_ => new RemoteAddressFilter("10.0.0.9")));
        using var trustedBrowser = SessionBrowser(trusted);
        using var start = await trustedBrowser.GetAsync(AuthorizationUrl());
        using var request = new HttpRequestMessage(HttpMethod.Get, start.Headers.Location);
        request.Headers.Add("X-Forwarded-For", "203.0.113.7");
        using var response = await trustedBrowser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("203.0.113.7", verifier.LastIp);
    }

    [Theory]
    [InlineData("Unknown")]
    [InlineData("ApiKey,ApiKey")]
    public void 不正なログインモードの指定は起動を拒否する(string modes)
    {
        using var factory = new BridgeFactory(configure: o => o.LoginModes = [.. modes.Split(',')]);
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Theory]
    [InlineData("https://other.example/users/login")]
    [InlineData("//other.example/login")]
    [InlineData("users/login")]
    [InlineData("/users/login?x=1")]
    public void ログインのパスは同一ホストのパスだけを許可する(string path)
    {
        using var factory = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["PleasanterSession"];
            o.PleasanterSession.LoginPath = path;
        });
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Theory]
    [InlineData("http://pleasanter:8080/", true, true)]
    [InlineData("http://pleasanter:8080/", false, false)]
    [InlineData("http://10.1.2.3:8080/", true, true)]
    [InlineData("http://svc.ns.svc.cluster.local/", true, true)]
    [InlineData("http://example.com/", true, false)]
    [InlineData("http://203.0.113.5/", true, false)]
    public void コンテナ間のHTTPは明示の許可があり内部のホストのときだけ受け付ける(string url, bool allow, bool accepted)
    {
        using var factory = new BridgeFactory(upstream: url, configure: o => o.PleasanterSession.AllowInternalHttp = allow);
        if (accepted)
        {
            using var browser = factory.Browser();
        }
        else
        {
            Assert.Throws<InvalidOperationException>(() => factory.Browser());
        }
    }

    [Fact]
    public void 内部ホストの判定は公開の名前とIPを許可しない()
    {
        Assert.True(BridgeSetup.IsInternalHost(new Uri("http://localhost/")));
        Assert.True(BridgeSetup.IsInternalHost(new Uri("http://172.20.0.5/")));
        Assert.False(BridgeSetup.IsInternalHost(new Uri("http://172.32.0.5/")));
        Assert.False(BridgeSetup.IsInternalHost(new Uri("http://8.8.8.8/")));
        Assert.False(BridgeSetup.IsInternalHost(new Uri("http://pleasanter.example.com/")));
        Assert.True(BridgeSetup.IsInternalHost(new Uri("http://pleasanter.internal/")));
    }

    [Fact]
    public void 転送するCookieは名前が一致するものと分割された名前だけにする()
    {
        var picked = PleasanterSessionCookies.Select(
            ["a=1; .AspNetCore.Cookies=chunks-2; .AspNetCore.CookiesC1=x; .AspNetCore.CookiesC2=y", "Pleasanter_SessionGuid=g; .AspNetCore.CookiesX=bad; .AspNetCore.Cookies2=bad"],
            ".AspNetCore.Cookies");
        Assert.Equal(".AspNetCore.Cookies=chunks-2; .AspNetCore.CookiesC1=x; .AspNetCore.CookiesC2=y", picked);
        Assert.Null(PleasanterSessionCookies.Select(["Pleasanter_SessionGuid=g"], ".AspNetCore.Cookies"));
        // 区切り・制御文字・空白を含む値は渡さない。
        Assert.Null(PleasanterSessionCookies.Select([".AspNetCore.Cookies=a\\b"], ".AspNetCore.Cookies"));
        Assert.Null(PleasanterSessionCookies.Select([".AspNetCore.Cookies=" + new string('a', 9000)], ".AspNetCore.Cookies"));
        // 値 1 つあたりの上限（SessionLink の既定 4096 文字）を超える Cookie があれば、何も転送しない。
        Assert.Null(PleasanterSessionCookies.Select([".AspNetCore.Cookies=" + new string('a', 4097)], ".AspNetCore.Cookies"));
        Assert.NotNull(PleasanterSessionCookies.Select([".AspNetCore.Cookies=" + new string('a', 4096)], ".AspNetCore.Cookies"));
    }

    [Fact]
    public async Task 値が長すぎる認証Cookieは転送せずPleasanterを呼ばずにログインへ転送する()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier);
        using var browser = SessionBrowser(factory, cookie: ".AspNetCore.Cookies=" + new string('a', 4097));
        using var response = await browser.GetAsync(await SessionLandingAsync(browser));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/users/login?ReturnUrl=", response.Headers.Location!.OriginalString);
        Assert.Equal(0, verifier.Calls);
    }

    [Fact]
    public async Task 本人確認はSessionLinkを通して設定のCookie名だけをapi_users_getへ渡す()
    {
        var verifier = new FakeVerifier(Alice);
        using var factory = SessionFactory(verifier, configure: o => o.PleasanterSession.CookieName = "Custom.Auth");
        using var browser = SessionBrowser(factory, cookie: ".AspNetCore.Cookies=other; Custom.Auth=mine; Custom.AuthC1=part");
        var consent = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.Contains("name=\"ticket\"", consent);
        Assert.EndsWith("/api/users/get", verifier.LastUri);
        Assert.Equal("Custom.Auth=mine; Custom.AuthC1=part", verifier.LastCookie);
    }

    [Theory]
    [InlineData(401, "", SessionCheck.NotLoggedIn)]
    [InlineData(403, "", SessionCheck.ApiUnavailable)]
    [InlineData(500, "", SessionCheck.Failed)]
    [InlineData(302, "", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":5,"LoginId":"alice","TenantId":1}]}}""", SessionCheck.Verified)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":"5","LoginId":"alice"}]}}""", SessionCheck.Verified)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":2,"Data":[{"UserId":5},{"UserId":6}]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":0,"Data":[]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"LoginId":"alice"}]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":0}]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":5,"TenantId":"x"}]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":5,"TenantId":1}]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":5,"LoginId":" ","TenantId":1}]}}""", SessionCheck.Failed)]
    [InlineData(200, """{"StatusCode":401,"Response":{"TotalCount":1,"Data":[{"UserId":5}]}}""", SessionCheck.Failed)]
    [InlineData(200, "<html>login</html>", SessionCheck.Failed)]
    [InlineData(200, "[]", SessionCheck.Failed)]
    public async Task 本人確認の応答のステータス件数IDを検証する(int status, string body, SessionCheck expected)
    {
        var handler = new RecordingHandler((HttpStatusCode)status, body);
        using var verifier = Sso(handler);
        var result = await verifier.VerifyAsync([".AspNetCore.Cookies=abc"], null, CancellationToken.None);
        Assert.Equal(expected, result.Status);
        if (expected == SessionCheck.Verified)
        {
            Assert.Equal(5, result.UserId);
        }
    }

    [Fact]
    public async Task 本人確認の要求はCookieだけを持ちAPIキーやSet_Cookieを保存せず次の呼び出しへ持ち越さない()
    {
        var handler = new RecordingHandler(HttpStatusCode.OK,
            """{"StatusCode":200,"Response":{"TotalCount":1,"Data":[{"UserId":5,"LoginId":"alice"}]}}""", setCookie: "Pleasanter_SessionGuid=fresh; path=/");
        using var verifier = Sso(handler);
        await verifier.VerifyAsync([".AspNetCore.Cookies=first; other=1"], IPAddress.Parse("203.0.113.7"), CancellationToken.None);
        await verifier.VerifyAsync([".AspNetCore.Cookies=second"], null, CancellationToken.None);
        Assert.Equal(2, handler.Requests.Count);
        var first = handler.Requests[0];
        Assert.Equal(HttpMethod.Post, first.Method);
        Assert.Equal("http://pleasanter:8080/api/users/get", first.Uri);
        Assert.Equal(".AspNetCore.Cookies=first", first.Cookie);
        Assert.Equal("203.0.113.7", first.ForwardedFor);
        Assert.False(first.HasApiKey);
        Assert.Contains("Own", first.Body);
        Assert.DoesNotContain("ApiKey", first.Body);
        // 2 回目は XFF を付けず、1 回目の応答の Set-Cookie も、1 回目の Cookie も持ち越さない。
        Assert.Equal(".AspNetCore.Cookies=second", handler.Requests[1].Cookie);
        Assert.Null(handler.Requests[1].ForwardedFor);
    }

    // SessionLink 0.6.0 で、未ログインの理由が None から NoCookie・Unauthorized に分かれた（#304）。
    // ラッパーは Status（NotLoggedIn）だけでログインへの転送を決めるので、どちらでも従来どおりログインへ送る。
    [Theory]
    [InlineData("", HttpStatusCode.OK, SessionCheck.NotLoggedIn, SessionFailureReason.NoCookie, 0)]
    [InlineData("Pleasanter_SessionGuid=only-guid", HttpStatusCode.OK, SessionCheck.NotLoggedIn, SessionFailureReason.NoCookie, 0)]
    [InlineData(".AspNetCore.Cookies=abc", HttpStatusCode.Unauthorized, SessionCheck.NotLoggedIn, SessionFailureReason.Unauthorized, 1)]
    [InlineData(".AspNetCore.Cookies=abc", HttpStatusCode.Forbidden, SessionCheck.ApiUnavailable, SessionFailureReason.None, 1)]
    public async Task 未ログインの理由はCookieなしと401で区別しStatusは変わらない(
        string cookie, HttpStatusCode status, SessionCheck expected, SessionFailureReason reason, int requests)
    {
        var handler = new RecordingHandler(status, "");
        using var verifier = Sso(handler);
        var result = await verifier.VerifyAsync([cookie], null, CancellationToken.None);
        Assert.Equal(expected, result.Status);
        Assert.Equal(reason, result.FailureReason);
        Assert.Equal(requests, handler.Requests.Count);
    }

    [Fact]
    public async Task 大きすぎる応答や通信の失敗は失敗として扱う()
    {
        var big = new RecordingHandler(HttpStatusCode.OK, new string(' ', 300000) + """{"StatusCode":200}""");
        using var verifier = Sso(big);
        var tooLarge = await verifier.VerifyAsync([".AspNetCore.Cookies=b"], null, CancellationToken.None);
        Assert.Equal(SessionCheck.Failed, tooLarge.Status);
        Assert.Equal(SessionFailureReason.ResponseTooLarge, tooLarge.FailureReason);
        using var broken = Sso(new RecordingHandler(HttpStatusCode.OK, "", throwError: true));
        var unreachable = await broken.VerifyAsync([".AspNetCore.Cookies=b"], null, CancellationToken.None);
        Assert.Equal(SessionCheck.Failed, unreachable.Status);
        Assert.Equal(SessionFailureReason.Unreachable, unreachable.FailureReason);
    }

    [Fact]
    public void SessionLinkの設定はラッパーの検証済みの設定から作る()
    {
        var options = BridgeSetup.SsoOptions(new BridgeOptions
        {
            PleasanterUrl = "https://pleasanter.example/",
            PleasanterSession = new PleasanterSessionOptions { CookieName = "Custom.Auth", TimeoutSeconds = 7 }
        });
        Assert.Equal(new Uri("https://pleasanter.example/"), options.BaseUrl);
        Assert.Equal("Custom.Auth", options.CookieName);
        Assert.Equal(TimeSpan.FromSeconds(7), options.Timeout);
        Assert.False(options.AllowInternalHttp);
        Assert.False(options.StrictVerification);
        Assert.Empty(options.AdditionalCookieNames);
        Assert.True(BridgeSetup.SsoOptions(new BridgeOptions { PleasanterUrl = "http://pleasanter:8080/" }).AllowInternalHttp);
    }

    private static PleasanterSsoClient Sso(HttpMessageHandler handler) =>
        new(BridgeSetup.SsoOptions(new BridgeOptions { PleasanterUrl = "http://pleasanter:8080/" }), handler);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ラッパーの静的ファイルはPleasanterと重ならない接頭辞で配信し画面が参照するすべてを取得できる(bool sessionMode)
    {
        using var factory = sessionMode ? SessionFactory(new FakeVerifier(Alice), both: true) : new BridgeFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        var links = Regex.Matches(page, "(?:href|src)=\"(/[^\"]+)\"").Select(m => WebUtility.HtmlDecode(m.Groups[1].Value))
            .Where(x => !x.StartsWith("/account/login") && !x.StartsWith("/connect")).Distinct().ToList();
        Assert.Contains(links, x => x.StartsWith("/account/assets/app.css"));
        Assert.Contains(links, x => x.StartsWith("/account/assets/app.js"));
        Assert.DoesNotContain(links, x => x.StartsWith("/assets/"));
        foreach (var link in links.Where(x => x.StartsWith("/account/assets/")))
        {
            using var response = await browser.GetAsync(link);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // 旧い /assets/ は配信しない（同一ホストの Pleasanter の /assets/ と重ならない）。
        using var old = await browser.GetAsync("/assets/app.css");
        Assert.Equal(HttpStatusCode.NotFound, old.StatusCode);
    }

    [Fact]
    public async Task CSRFの検証に失敗したら本文のない400ではなく再接続を促す案内を返す()
    {
        using var factory = SessionFactory(new FakeVerifier(Alice));
        using var browser = SessionBrowser(factory);
        // ログアウトで CSRF 用 Cookie が消えた状況（トークンも Cookie もない POST）。
        using var response = await browser.PostAsync("/account/consent?culture=ja", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["decision"] = "approve", ["ticket"] = "x", ["requestTicket"] = "x" }));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        Assert.Contains("role=\"alert\"", body);
        Assert.Contains("ログアウトされた可能性", body);
        Assert.DoesNotContain("<form", body);
        Assert.Contains("style-src 'self'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
    }

    // SessionLink の PleasanterSsoClient（本物）を、偽の Pleasanter（HttpMessageHandler）へ向けて登録する。
    // Cookie の選別・本人確認の応答の解釈は SessionLink のまま通り、ラッパーとの結合を確かめる。
    private static void UseFakePleasanter(IServiceCollection services, FakeVerifier verifier)
    {
        services.RemoveAll<PleasanterSsoClient>();
        services.AddSingleton(provider => new PleasanterSsoClient(BridgeSetup.SsoOptions(provider.GetRequiredService<BridgeOptions>()), verifier));
    }

    // 偽の Pleasanter の POST /api/users/get。Result の状態を、本体と同じ形の応答（401・403・500・本人行の JSON）にして返す。
    private sealed class FakeVerifier(SessionResult result) : HttpMessageHandler
    {
        public SessionResult Result { get; set; } = result;
        public string? LastCookie { get; private set; }
        public string? LastIp { get; private set; }
        public string? LastUri { get; private set; }
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            LastUri = request.RequestUri!.AbsolutePath;
            LastCookie = request.Headers.TryGetValues("Cookie", out var cookie) ? string.Join("; ", cookie) : null;
            LastIp = request.Headers.TryGetValues("X-Forwarded-For", out var xff) ? xff.Single() : null;
            var status = Result.Status switch
            {
                SessionCheck.Verified => HttpStatusCode.OK,
                SessionCheck.NotLoggedIn => HttpStatusCode.Unauthorized,
                SessionCheck.ApiUnavailable => HttpStatusCode.Forbidden,
                _ => HttpStatusCode.InternalServerError
            };
            var row = new Dictionary<string, object> { ["UserId"] = Result.UserId, ["LoginId"] = Result.LoginId };
            if (Result.TenantId is { } tenant)
            {
                row["TenantId"] = tenant;
            }

            var body = status == HttpStatusCode.OK
                ? System.Text.Json.JsonSerializer.Serialize(new { StatusCode = 200, Response = new { TotalCount = 1, Data = new[] { row } } })
                : "";
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class RemoteAddressFilter(string address) : IStartupFilter
    {
        public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) => app =>
        {
            app.Use((context, continuation) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse(address);
                return continuation();
            });
            next(app);
        };
    }

    private sealed record Captured(HttpMethod Method, string Uri, string? Cookie, string? ForwardedFor, bool HasApiKey, string Body);

    private sealed class RecordingHandler(HttpStatusCode status, string body, string? setCookie = null, bool throwError = false) : HttpMessageHandler
    {
        public List<Captured> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (throwError)
            {
                throw new HttpRequestException("connection refused");
            }

            Requests.Add(new Captured(request.Method, request.RequestUri!.ToString(),
                request.Headers.TryGetValues("Cookie", out var cookie) ? string.Join("; ", cookie) : null,
                request.Headers.TryGetValues("X-Forwarded-For", out var xff) ? xff.Single() : null,
                request.Headers.Contains("X-API-Key") || request.Headers.Contains("Authorization"),
                request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken)));
            var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            if (setCookie is not null)
            {
                response.Headers.Add("Set-Cookie", setCookie);
            }

            return response;
        }
    }
}
