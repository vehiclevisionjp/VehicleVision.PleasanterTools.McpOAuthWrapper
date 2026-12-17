using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ログイン再利用モードでの createapikey による API キーの自動発行（#221、規約 7 の特例 2(b)）の試験。
public sealed partial class BridgeFlowTests
{
    private const string IssuedKey = "issued-key-221";

    // 本体の createapikey を模す。呼ばれた回数と Cookie を記録し、指定があれば Users.ApiKey を更新する（本体の挙動の模擬）。
    private sealed class FakeCreator : IPleasanterApiKeyCreator
    {
        public ApiKeyCreation Result { get; set; } = ApiKeyCreation.Accepted;
        public bool SetsKey { get; set; } = true;
        public Action<string>? Issue { get; set; }
        public int Calls { get; private set; }
        public string? LastCookie { get; private set; }

        public Task<ApiKeyCreation> CreateAsync(string cookieHeader, string? clientIp, CancellationToken cancellationToken)
        {
            Calls++;
            LastCookie = cookieHeader;
            if (SetsKey)
            {
                Issue?.Invoke(IssuedKey);
            }

            return Task.FromResult(Result);
        }
    }

    private static (BridgeFactory Factory, FakeCreator Creator, FakeVerifier Verifier) CreateKeyFactory(bool allow = true, bool missingKey = true,
        CapturingLogs? logs = null, Action<BridgeOptions>? configure = null)
    {
        var creator = new FakeCreator();
        var verifier = new FakeVerifier(Alice);
        var factory = SessionFactory(verifier, configure: o =>
        {
            o.PleasanterSession.AllowCreateApiKey = allow;
            configure?.Invoke(o);
        }, services: s =>
        {
            s.RemoveAll<IPleasanterApiKeyCreator>();
            s.AddSingleton<IPleasanterApiKeyCreator>(creator);
            if (logs is not null)
            {
                s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
            }
        });
        creator.Issue = key => factory.ChangeUser("ApiKey", key);
        if (missingKey)
        {
            factory.ChangeUser("ApiKey", "");
        }

        return (factory, creator, verifier);
    }

    private static async Task<HttpResponseMessage> ConfirmCreateAsync(HttpClient browser, string offer, string decision = "create")
    {
        var form = new Dictionary<string, string> { ["decision"] = decision, ["createTicket"] = Hidden(offer, "createTicket") };
        return await PostAsync(browser, AuthorizationUrl(), offer, form);
    }

    private static string Decoded(string html) => WebUtility.HtmlDecode(html);

    [Fact]
    public async Task 設定が無効なら確認画面を出さずcreateapikeyも呼ばない()
    {
        var (factory, creator, _) = CreateKeyFactory(allow: false);
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var page = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.DoesNotContain("createTicket", page);
        Assert.Contains("API キーがありません", Decoded(page));
        // 直接 POST しても受け付けない（正しい CSRF トークンがあっても 404）。
        using var post = await PostAsync(browser, AuthorizationUrl(), page, new() { ["decision"] = "create", ["createTicket"] = "x" });
        Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
        Assert.Equal(0, creator.Calls);
    }

    [Fact]
    public async Task 既存のキーがある利用者には有効でも呼ばず通常の同意へ進む()
    {
        var (factory, creator, _) = CreateKeyFactory(missingKey: false);
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var page = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.DoesNotContain("createTicket", page);
        Assert.Contains("name=\"ticket\"", page);
        Assert.Equal(0, creator.Calls);
    }

    [Fact]
    public async Task キー未発行で明示して実行したときだけ呼び発行後の再確認を経て同意からMCPまで通る()
    {
        var logs = new CapturingLogs();
        var (factory, creator, _) = CreateKeyFactory(logs: logs);
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        // 確認画面: 何が起きるかを説明し、ここまでは呼ばない。
        Assert.Equal(0, creator.Calls);
        Assert.Contains("createTicket", offer);
        var text = Decoded(offer);
        Assert.Contains("新しい API キー", text);
        Assert.Contains("既存の AI との接続には影響しません", text);
        Assert.Contains("表示されません", text);
        Assert.DoesNotContain("name=\"ticket\"", offer);

        var confirmed = await ConfirmCreateAsync(browser, offer);
        var consent = await confirmed.Content.ReadAsStringAsync();
        Assert.Equal(1, creator.Calls);
        Assert.Equal(".AspNetCore.Cookies=session-value", creator.LastCookie);
        Assert.DoesNotContain(IssuedKey, consent);
        Assert.Contains("name=\"ticket\"", consent);
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = System.Text.Json.JsonDocument.Parse(await token.Content.ReadAsStringAsync()).RootElement;
        Assert.DoesNotContain(IssuedKey, payload.ToString());
        using var mcp = await browser.SendAsync(McpRequest(payload.GetProperty("access_token").GetString()!));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        // キーは従来どおり Users から読んで上流へ渡す。
        Assert.Equal([IssuedKey], factory.Upstream.Keys);

        // 監査は「誰の・どの方式で」だけ。キー・Cookie は、Trace ログにも出ない。
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("監査: API キーの発行を要求しました（方式 createapikey、UserId 1）", logText);
        Assert.DoesNotContain(IssuedKey, logText);
        Assert.DoesNotContain("session-value", logText);
        Assert.DoesNotContain("original-key", logText);
    }

    [Fact]
    public async Task 取り消しでは呼ばず戻り先へaccess_deniedを返す()
    {
        var (factory, creator, _) = CreateKeyFactory();
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        using var denied = await ConfirmCreateAsync(browser, offer, "deny");
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.Contains("error=access_denied", denied.Headers.Location!.OriginalString);
        Assert.Equal(0, creator.Calls);
    }

    [Fact]
    public async Task 実行の票は一度だけ使え再利用や二重送信では呼ばない()
    {
        var (factory, creator, _) = CreateKeyFactory();
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        await ConfirmCreateAsync(browser, offer);
        Assert.Equal(1, creator.Calls);
        factory.ChangeUser("ApiKey", "");
        using var again = await ConfirmCreateAsync(browser, offer);
        Assert.Contains("role=\"alert\"", await again.Content.ReadAsStringAsync());
        Assert.Equal(1, creator.Calls);
    }

    [Fact]
    public async Task 確認画面のあとに別経路でキーが発行されていたら呼ばない()
    {
        var (factory, creator, _) = CreateKeyFactory();
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        factory.ChangeUser("ApiKey", "other-route-key");
        using var response = await ConfirmCreateAsync(browser, offer);
        Assert.Contains("name=\"ticket\"", await response.Content.ReadAsStringAsync());
        Assert.Equal(0, creator.Calls);
        // 既存のキーは変わらない。
        Assert.Equal("other-route-key", factory.ReadApiKey(1));
    }

    [Fact]
    public async Task 確認画面のあとに別人へ切り替わっていたら呼ばない()
    {
        var (factory, creator, verifier) = CreateKeyFactory();
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        verifier.Result = new SessionResult(SessionCheck.Verified, 3, "bob", 1);
        using var response = await ConfirmCreateAsync(browser, offer);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("role=\"alert\"", body);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Equal(0, creator.Calls);
    }

    [Theory]
    [InlineData(ApiKeyCreation.Forbidden, "許可しませんでした")]
    [InlineData(ApiKeyCreation.NotLoggedIn, "有効期限")]
    [InlineData(ApiKeyCreation.Failed, "確認できませんでした")]
    [InlineData(ApiKeyCreation.Accepted, "確認できません。管理者")]
    public async Task 失敗では案内を出しキーが無いまま同意へ進まず再試行できる(ApiKeyCreation result, string expected)
    {
        var (factory, creator, _) = CreateKeyFactory();
        using var disposable = factory;
        creator.Result = result;
        creator.SetsKey = false;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        using var response = await ConfirmCreateAsync(browser, offer);
        var body = Decoded(await response.Content.ReadAsStringAsync());
        Assert.Contains(expected, body);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Equal(1, creator.Calls);
        // 再試行は、本人確認からやり直し、Users を読み直す。キーがまだ無ければ確認画面が再び出る（自動では呼ばない）。
        Assert.Contains("action=\"/account/pleasanter\"", body);
        var retry = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.Contains("createTicket", retry);
        Assert.Equal(1, creator.Calls);
    }

    [Fact]
    public async Task 応答が失敗でも既にキーがあれば二重に呼ばず続行する()
    {
        // 本体は処理したが応答が届かなかった（タイムアウト）状況。再試行しても呼ばない。
        var (factory, creator, _) = CreateKeyFactory();
        using var disposable = factory;
        creator.Result = ApiKeyCreation.Failed;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        using var response = await ConfirmCreateAsync(browser, offer);
        Assert.Contains("name=\"ticket\"", await response.Content.ReadAsStringAsync());
        Assert.Equal(1, creator.Calls);
        var next = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.Contains("name=\"ticket\"", next);
        Assert.Equal(1, creator.Calls);
    }

    [Fact]
    public async Task 許可拒否リストで拒否された利用者には機会も出さず呼ばない()
    {
        var (factory, creator, _) = CreateKeyFactory(configure: o => o.ConnectionAccess.Deny.UserIds = [1]);
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var page = await PageAsync(browser, await SessionLandingAsync(browser));
        Assert.Contains(DeniedMessage, Decoded(page));
        Assert.DoesNotContain("createTicket", page);
        Assert.Equal(0, creator.Calls);
    }

    [Fact]
    public async Task CSRFのトークンがない実行は拒否し呼ばない()
    {
        var (factory, creator, _) = CreateKeyFactory();
        using var disposable = factory;
        using var browser = SessionBrowser(factory);
        var offer = await PageAsync(browser, await SessionLandingAsync(browser));
        using var response = await browser.PostAsync("/account/createapikey?culture=ja", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["decision"] = "create", ["createTicket"] = Hidden(offer, "createTicket"), ["requestTicket"] = Hidden(offer, "requestTicket") }));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, creator.Calls);
    }

    [Fact]
    public void createapikeyの許可はログイン再利用モードがないと起動を拒否する()
    {
        using var factory = new BridgeFactory(configure: o => o.PleasanterSession.AllowCreateApiKey = true);
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Theory]
    [InlineData(200, ApiKeyCreation.Accepted)]
    [InlineData(204, ApiKeyCreation.Accepted)]
    [InlineData(401, ApiKeyCreation.NotLoggedIn)]
    [InlineData(403, ApiKeyCreation.Forbidden)]
    [InlineData(400, ApiKeyCreation.Failed)]
    [InlineData(302, ApiKeyCreation.NotLoggedIn)]
    [InlineData(500, ApiKeyCreation.Failed)]
    public async Task createapikeyの応答はステータスだけで分類する(int status, ApiKeyCreation expected)
    {
        var creator = new PleasanterApiKeyCreator(new BridgeOptions { PleasanterUrl = "http://pleasanter:8080/" }, new CreateHandler((HttpStatusCode)status));
        Assert.Equal(expected, await creator.CreateAsync(".AspNetCore.Cookies=abc", null, CancellationToken.None));
    }

    [Fact]
    public async Task createapikeyの要求はCookieとControlIdだけで応答の本文は読まず通信の失敗は失敗にする()
    {
        var handler = new CreateHandler(HttpStatusCode.OK);
        var creator = new PleasanterApiKeyCreator(new BridgeOptions { PleasanterUrl = "http://pleasanter:8080/" }, handler);
        await creator.CreateAsync(".AspNetCore.Cookies=first", "203.0.113.7", CancellationToken.None);
        await creator.CreateAsync(".AspNetCore.Cookies=second", null, CancellationToken.None);
        var first = handler.Requests[0];
        Assert.Equal(HttpMethod.Post, first.Method);
        Assert.Equal("http://pleasanter:8080/users/createapikey", first.Uri);
        Assert.Equal("ControlId=CreateApiKey", first.Body);
        Assert.Equal(".AspNetCore.Cookies=first", first.Cookie);
        Assert.Equal("203.0.113.7", first.ForwardedFor);
        Assert.False(first.HasApiKey);
        Assert.Equal(".AspNetCore.Cookies=second", handler.Requests[1].Cookie);
        Assert.Null(handler.Requests[1].ForwardedFor);
        // 応答の本文（キーを含む）は一度も読まれていない。
        Assert.Equal(0, handler.BodyReads);
        var broken = new PleasanterApiKeyCreator(new BridgeOptions { PleasanterUrl = "http://pleasanter:8080/" }, new CreateHandler(HttpStatusCode.OK, fail: true));
        Assert.Equal(ApiKeyCreation.Failed, await broken.CreateAsync("a=b", null, CancellationToken.None));
    }

    [Fact]
    public void 新しい文言は7言語すべてにある()
    {
        var names = new[] { "StepCreateKey", "CreateKeyExplain", "CreateKeyPoint1", "CreateKeyPoint2", "CreateKeyPoint3", "CreateKeyButton",
            "CreateKeyForbidden", "CreateKeyFailed", "CreateKeyNotIssued" };
        var manager = new System.Resources.ResourceManager("VehicleVision.PleasanterTools.McpOAuthWrapper.Resources.UiText", typeof(UiText).Assembly);
        foreach (var culture in new[] { "ja", "en", "zh", "de", "ko", "es", "vi" })
        {
            var info = culture == "en" ? System.Globalization.CultureInfo.InvariantCulture : new System.Globalization.CultureInfo(culture);
            foreach (var name in names)
            {
                var value = manager.GetString(name, info);
                Assert.False(string.IsNullOrWhiteSpace(value), $"{culture}/{name}");
                if (culture != "en")
                {
                    Assert.NotEqual(manager.GetString(name, System.Globalization.CultureInfo.InvariantCulture), value);
                }
            }
        }
    }

    // 応答の本文を、読まれたかどうかを数えられる内容で返す。
    private sealed class CreateHandler(HttpStatusCode status, bool fail = false) : HttpMessageHandler
    {
        public List<Captured> Requests { get; } = [];
        public int BodyReads { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (fail)
            {
                throw new HttpRequestException("connection refused");
            }

            Requests.Add(new Captured(request.Method, request.RequestUri!.ToString(),
                request.Headers.TryGetValues("Cookie", out var cookie) ? string.Join("; ", cookie) : null,
                request.Headers.TryGetValues("X-Forwarded-For", out var xff) ? xff.Single() : null,
                request.Headers.Contains("X-API-Key") || request.Headers.Contains("Authorization"),
                request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken)));
            return new HttpResponseMessage(status) { Content = new CountingContent(() => BodyReads++) };
        }
    }

    private sealed class CountingContent(Action onRead) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context)
        {
            onRead();
            return stream.WriteAsync(Encoding.UTF8.GetBytes("{\"key\":\"" + new string('a', 128) + "\"}")).AsTask();
        }

        protected override bool TryComputeLength(out long length)
        {
            length = -1;
            return false;
        }
    }
}
