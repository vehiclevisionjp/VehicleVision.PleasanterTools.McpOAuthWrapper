using Microsoft.AspNetCore.Http;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// Windows ログインモード（統合 Windows 認証。#314）の試験。OS／IIS の本人確認は偽の認証スキーム（IIS の Windows スキームの代わり）で置き換える。
// 実機（Kestrel + Negotiate）の確認は _development/Windows ログインモードの検証記録.md。
public sealed partial class BridgeFlowTests
{
    private const string WindowsFailedMessage = "Windows アカウントでの本人確認を完了できませんでした";

    // X-Test-Windows: 認証方式|名前 があれば、その本人として認証済みにする。invalid なら資格情報の誤り。
    private sealed class FakeWindowsHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue("X-Test-Windows", out var value))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            if (value == "invalid")
            {
                return Task.FromResult(AuthenticateResult.Fail("invalid credentials"));
            }

            var parts = value.ToString().Split('|', 2);
            var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, parts[1])], parts[0], ClaimTypes.Name, ClaimTypes.Role);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
        }

        protected override Task HandleChallengeAsync(AuthenticationProperties properties)
        {
            Response.StatusCode = StatusCodes.Status401Unauthorized;
            Response.Headers.WWWAuthenticate = "Negotiate";
            return Task.CompletedTask;
        }
    }

    private static BridgeFactory WindowsFactory(Action<BridgeOptions>? configure = null, CapturingLogs? logs = null, bool withApiKey = false,
        bool fakeScheme = true)
    {
        var factory = new BridgeFactory(configure: o =>
        {
            o.LoginModes = withApiKey ? ["ApiKey", "Windows"] : ["Windows"];
            o.Windows.Provider = WindowsLoginProvider.Iis;
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (fakeScheme)
            {
                s.AddAuthentication().AddScheme<AuthenticationSchemeOptions, FakeWindowsHandler>(WindowsLoginOptions.IisScheme, _ => { });
            }

            if (logs is not null)
            {
                AddTraceLogs(s, logs);
            }
        });
        // 本体が統合 Windows 認証で登録する LoginId（ドメイン\アカウント名）。
        factory.Sql(@"INSERT INTO Users VALUES (1, 10, 'CORP\user-a', NULL, 'winkey', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        return factory;
    }

    // 認可画面 → ボタン（POST start）→ return を、指定した本人で開く。
    private static async Task<(HttpResponseMessage Return, string StartBody)> WindowsRunAsync(HttpClient browser, string? identity, string? page = null)
    {
        page ??= await PageAsync(browser, AuthorizationUrl());
        var form = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken"),
            ["requestTicket"] = Hidden(page, "requestTicket")
        };
        using var start = await browser.PostAsync("/account/windows/start", new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        using var request = new HttpRequestMessage(HttpMethod.Get, start.Headers.Location);
        if (identity is not null)
        {
            request.Headers.TryAddWithoutValidation("X-Test-Windows", identity);
        }

        return (await browser.SendAsync(request), page);
    }

    private static async Task<string> BodyAsync(HttpResponseMessage response) => WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());

    [Fact]
    public async Task Windowsは既定で無効で入口もボタンも出ない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.DoesNotContain("/account/windows/start", page);
        // 開始はアンチフォージェリの検証が先に働く。アンチフォージェリが通っても、無効なら 404。
        var form = new Dictionary<string, string> { ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken"), ["requestTicket"] = Hidden(page, "requestTicket") };
        Assert.Equal(HttpStatusCode.NotFound, (await browser.PostAsync("/account/windows/start", new FormUrlEncodedContent(form))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/windows/return?t=x")).StatusCode);
        // Negotiate も登録されない。
        Assert.Null(await factory.Services.GetRequiredService<IAuthenticationSchemeProvider>().GetSchemeAsync(WindowsLoginOptions.NegotiateScheme));
    }

    [Fact]
    public async Task 有効にすると認可画面にボタンが出て表示名を変えられる()
    {
        using var only = WindowsFactory();
        using var onlyBrowser = only.Browser();
        var page = WebUtility.HtmlDecode(await PageAsync(onlyBrowser, AuthorizationUrl()));
        Assert.Contains("action=\"/account/windows/start?culture=", page);
        Assert.Contains("Windows アカウントで続行", page);
        Assert.DoesNotContain("name=\"apiKey\"", page);

        using var both = WindowsFactory(o => o.Windows.DisplayName = "社内アカウントで続行", withApiKey: true);
        using var bothBrowser = both.Browser();
        var combined = WebUtility.HtmlDecode(await PageAsync(bothBrowser, AuthorizationUrl()));
        Assert.Contains("name=\"apiKey\"", combined);
        Assert.Contains("社内アカウントで続行", combined);
    }

    [Fact]
    public async Task 開始は票が無効なら断り有効なら本人確認の入口へ送る()
    {
        using var factory = WindowsFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        var token = Hidden(page, "__RequestVerificationToken");
        using var bad = await browser.PostAsync("/account/windows/start", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["__RequestVerificationToken"] = token, ["requestTicket"] = "invalid" }));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        // アンチフォージェリがなければ拒否する。
        using var forged = await browser.PostAsync("/account/windows/start", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["requestTicket"] = Hidden(page, "requestTicket") }));
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);

        var (response, _) = await WindowsRunAsync(browser, null, page);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task 資格情報がない最初の要求は401で本人確認を求め資格情報が違えば拒否として残す()
    {
        var logs = new CapturingLogs();
        using var factory = WindowsFactory(logs: logs);
        using var browser = factory.Browser();
        var (first, _) = await WindowsRunAsync(browser, null);
        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Contains("Negotiate", first.Headers.WwwAuthenticate.ToString());
        Assert.DoesNotContain("Windows ログインを拒否しました", string.Join("\n", logs.Messages));

        var (wrong, _) = await WindowsRunAsync(browser, "invalid");
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Contains("資格情報の検証に失敗", string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task 登録済みの本人はWindows認証から同意トークンMCPまで通り名前とキーを残さない()
    {
        var logs = new CapturingLogs();
        using var factory = WindowsFactory(logs: logs);
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await BodyAsync(response);
        Assert.Contains("name=\"ticket\"", body);
        Assert.Contains(@"CORP\user-a", body);
        var payload = await OidcMcpAsync(factory, browser, body);
        Assert.Equal(["winkey"], factory.Upstream.Keys);
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("Windows ログインを確認しました（UserId 10）", logText);
        Assert.DoesNotContain(@"CORP\user-a", logText);
        Assert.DoesNotContain("winkey", logText + payload + body);
    }

    [Theory]
    [InlineData(@"Basic|CORP\user-a")]
    [InlineData(@"Cookies|CORP\user-a")]
    [InlineData(@"|CORP\user-a")]
    [InlineData("Negotiate|")]
    public async Task 信頼する認証方式以外と名前のない本人は通さない(string identity)
    {
        using var factory = WindowsFactory();
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, identity);
        var body = await BodyAsync(response);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains(WindowsFailedMessage, body);
    }

    [Theory]
    [InlineData("Kerberos")]
    [InlineData("NTLM")]
    [InlineData("negotiate")]
    public async Task 信頼する3つの認証方式は通る(string type)
    {
        using var factory = WindowsFactory();
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, type + @"|CORP\user-a");
        Assert.Contains("name=\"ticket\"", await BodyAsync(response));
    }

    [Fact]
    public async Task Windowsの未登録の利用者は拒否し利用者を作らない()
    {
        var logs = new CapturingLogs();
        using var factory = WindowsFactory(logs: logs);
        using var browser = factory.Browser();
        var before = CountUsers(factory);
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\nobody");
        var body = await BodyAsync(response);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains(WindowsFailedMessage, body);
        Assert.Equal(before, CountUsers(factory));
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.DoesNotContain("nobody", logText);
        Assert.Contains("Users に一意に対応する行がない", logText);
    }

    [Fact]
    public async Task 大文字小文字は既定で区別し指定すれば区別しない()
    {
        using (var strict = WindowsFactory())
        using (var browser = strict.Browser())
        {
            var (response, _) = await WindowsRunAsync(browser, @"Negotiate|corp\USER-A");
            Assert.Contains(WindowsFailedMessage, await BodyAsync(response));
        }

        using var loose = WindowsFactory(o => o.Windows.CaseInsensitive = true);
        using var looseBrowser = loose.Browser();
        var (ok, _) = await WindowsRunAsync(looseBrowser, @"Negotiate|corp\USER-A");
        Assert.Contains("name=\"ticket\"", await BodyAsync(ok));
    }

    [Fact]
    public async Task ドメインを絞ると一覧にないドメインとドメインなしを断る()
    {
        using var factory = WindowsFactory(o => o.Windows.AllowedDomains = ["corp"]);
        factory.Sql("INSERT INTO Users VALUES (1, 11, 'user-a', NULL, 'k2', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0); INSERT INTO Users VALUES (1, 12, 'OTHER\\user-a', NULL, 'k3', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var browser = factory.Browser();
        Assert.Contains("name=\"ticket\"", await BodyAsync((await WindowsRunAsync(browser, @"Negotiate|CORP\user-a")).Return));
        Assert.DoesNotContain("name=\"ticket\"", await BodyAsync((await WindowsRunAsync(browser, @"Negotiate|OTHER\user-a")).Return));
        Assert.DoesNotContain("name=\"ticket\"", await BodyAsync((await WindowsRunAsync(browser, "Negotiate|user-a")).Return));
    }

    [Fact]
    public async Task アカウント名だけの対応規則ではドメインを除いて引く()
    {
        using var factory = WindowsFactory(o => o.Windows.LoginIdFormat = WindowsLoginIdFormat.AccountName);
        factory.Sql("INSERT INTO Users VALUES (1, 11, 'user-b', NULL, 'k2', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-b");
        Assert.Contains("name=\"ticket\"", await BodyAsync(response));
        // 既定の Exact なら、ドメイン付きの名前はアカウント名だけの行に一致しない（上の factory と同じ名前を Exact で引く）。
        using var exact = WindowsFactory();
        exact.Sql("INSERT INTO Users VALUES (1, 11, 'user-b', NULL, 'k2', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var exactBrowser = exact.Browser();
        Assert.DoesNotContain("name=\"ticket\"", await BodyAsync((await WindowsRunAsync(exactBrowser, @"Negotiate|CORP\user-b")).Return));
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2020-01-01 00:00:00")]
    [InlineData("UserSettings", "{\"DisableApi\":true}")]
    public async Task Windowsの無効ロック期限切れAPI禁止の利用者は断る(string column, string value)
    {
        using var factory = WindowsFactory();
        factory.ChangeUser(column, value, 10);
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        var body = await BodyAsync(response);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains(WindowsFailedMessage, body);
    }

    [Fact]
    public async Task WindowsのAPIキー未発行の利用者には発行の案内を出す()
    {
        using var factory = WindowsFactory();
        factory.ChangeUser("ApiKey", "", 10);
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        var body = await BodyAsync(response);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains("API キーが未発行です", body);
    }

    [Fact]
    public async Task Windowsの許可拒否リストの拒否は同意の前で止める()
    {
        var logs = new CapturingLogs();
        using var factory = WindowsFactory(o => o.ConnectionAccess.Deny.UserIds = [10], logs: logs);
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        var body = await BodyAsync(response);
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains(DeniedMessage, body);
        Assert.Contains("モード Windows", string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task Windowsの古い票や別の用途の票では本人確認に進めない()
    {
        using var factory = WindowsFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        using var request = new HttpRequestMessage(HttpMethod.Get, "/account/windows/return?t=invalid");
        request.Headers.TryAddWithoutValidation("X-Test-Windows", @"Negotiate|CORP\user-a");
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.SendAsync(request)).StatusCode);
        // 認可画面の票（目的が違う）をそのまま渡しても通らない。
        using var swapped = new HttpRequestMessage(HttpMethod.Get, "/account/windows/return?t=" + Uri.EscapeDataString(Hidden(page, "requestTicket")));
        swapped.Headers.TryAddWithoutValidation("X-Test-Windows", @"Negotiate|CORP\user-a");
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.SendAsync(swapped)).StatusCode);
    }

    [Fact]
    public async Task 同意の確定時にWindowsを無効にした構成では通さない()
    {
        using var factory = WindowsFactory();
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        var body = await BodyAsync(response);
        // 同じ票を、Windows を有効にしていない別の構成へ渡しても、同意の確定は拒否される。
        using var other = new BridgeFactory();
        using var otherBrowser = other.Browser();
        using var approval = await otherBrowser.PostAsync("/account/consent", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["decision"] = "approve", ["ticket"] = Hidden(body, "ticket"), ["requestTicket"] = Hidden(body, "requestTicket") }));
        Assert.NotEqual(HttpStatusCode.Redirect, approval.StatusCode);
    }

    [Fact]
    public void AutoはIISの環境変数で判定し明示の指定はそれに勝つ()
    {
        var auto = new WindowsLoginOptions();
        Assert.Equal(WindowsLoginProvider.Negotiate, auto.EffectiveProvider(_ => null));
        Assert.Equal(WindowsLoginProvider.Iis, auto.EffectiveProvider(name => name == "ASPNETCORE_IIS_PHYSICAL_PATH" ? @"C:\inetpub\app" : null));
        var pinned = new WindowsLoginOptions { Provider = WindowsLoginProvider.Negotiate };
        Assert.Equal(WindowsLoginProvider.Negotiate, pinned.EffectiveProvider(_ => @"C:\inetpub\app"));
        Assert.Equal("Windows", new WindowsLoginOptions { Provider = WindowsLoginProvider.Iis }.EffectiveScheme());
    }

    [Fact]
    public async Task Negotiateを選ぶと標準のNegotiateが登録されIISでは登録されない()
    {
        using var negotiate = WindowsFactory(o => o.Windows.Provider = WindowsLoginProvider.Negotiate, fakeScheme: false);
        using var browser = negotiate.Browser();
        Assert.NotNull(await negotiate.Services.GetRequiredService<IAuthenticationSchemeProvider>().GetSchemeAsync(WindowsLoginOptions.NegotiateScheme));
        using var iis = WindowsFactory();
        using var iisBrowser = iis.Browser();
        Assert.Null(await iis.Services.GetRequiredService<IAuthenticationSchemeProvider>().GetSchemeAsync(WindowsLoginOptions.NegotiateScheme));
    }

    [Fact]
    public void 設定の綴りや型の誤りと範囲外は起動時に拒否する()
    {
        static IConfiguration Config(params (string, string?)[] values) => new ConfigurationBuilder().AddInMemoryCollection(
            values.Select(v => new KeyValuePair<string, string?>(v.Item1, v.Item2))).Build();
        var ex = Assert.Throws<InvalidOperationException>(() => WindowsLoginConfigCheck.Validate(Config(("Windows:Provder", "Iis"),
            ("Windows:Provider", "Kerberos"), ("Windows:LoginIdFormat", "Upn"), ("Windows:CaseInsensitive", "yes"), ("Windows:AllowedDomains", "corp"))));
        Assert.Contains("Provder", ex.Message);
        Assert.Contains("Windows:Provider", ex.Message);
        Assert.Contains("LoginIdFormat", ex.Message);
        Assert.Contains("CaseInsensitive", ex.Message);
        Assert.Contains("AllowedDomains", ex.Message);
        WindowsLoginConfigCheck.Validate(Config(("Windows:Provider", "iis"), ("Windows:AllowedDomains:0", "CORP")));
        Assert.Throws<InvalidOperationException>(() => new WindowsLoginOptions { AllowedDomains = [@"CORP\x"] }.Validate());
        Assert.Throws<InvalidOperationException>(() => new WindowsLoginOptions { AllowedDomains = ["a@b"] }.Validate());
        Assert.Throws<InvalidOperationException>(() => new WindowsLoginOptions { DisplayName = new string('x', 65) }.Validate());
        Assert.Throws<InvalidOperationException>(() => new WindowsLoginOptions { Provider = (WindowsLoginProvider)9 }.Validate());
    }

    [Fact]
    public void 未知のログインモード名は拒否しWindowsは受け付ける()
    {
        using var ok = new BridgeFactory(configure: o => { o.LoginModes = ["Windows"]; o.Windows.Provider = WindowsLoginProvider.Iis; });
        _ = ok.Browser();
        using var bad = new BridgeFactory(configure: o => o.LoginModes = ["Windows", "Saml"]);
        Assert.Throws<InvalidOperationException>(() => bad.Browser());
    }

    [Theory]
    [InlineData(true, "Negotiate", false, @"CORP\a", "", @"CORP\a")]
    [InlineData(true, "Kerberos", false, @"CORP\a", "", @"CORP\a")]
    [InlineData(false, "Negotiate", false, @"CORP\a", "認証されていない", null)]
    [InlineData(true, "Basic", false, @"CORP\a", "信頼しない認証方式", null)]
    [InlineData(true, null, false, @"CORP\a", "信頼しない認証方式", null)]
    [InlineData(true, "Negotiate", true, @"CORP\a", "匿名またはゲスト", null)]
    [InlineData(true, "Negotiate", false, "  ", "ログイン名が空または不正", null)]
    [InlineData(true, "Negotiate", false, "CORP\\", "ログイン名が空または不正", null)]
    [InlineData(true, "Negotiate", false, "CORP\\a\nb", "ログイン名が空または不正", null)]
    public void ログイン名の規則は純粋な関数として信頼条件を守る(bool authenticated, string? type, bool anonymous, string? name, string failure, string? expected)
    {
        var result = WindowsLoginNameRules.Resolve(authenticated, type, anonymous, name, [], WindowsLoginIdFormat.Exact, out var reason);
        Assert.Equal(expected, result);
        Assert.Equal(failure, reason);
        Assert.Equal(@"a", WindowsLoginNameRules.Resolve(true, "NTLM", false, @"CORP\a", [], WindowsLoginIdFormat.AccountName, out _));
        Assert.Null(WindowsLoginNameRules.Resolve(true, "NTLM", false, @"CORP\a", ["OTHER"], WindowsLoginIdFormat.Exact, out var domainFailure));
        Assert.Equal("許可外のドメイン", domainFailure);
    }
}
