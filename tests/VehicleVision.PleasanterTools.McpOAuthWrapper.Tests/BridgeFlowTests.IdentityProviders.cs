using System.Net;
using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 複数の IdP の登録（IdentityProviders。#297）の試験。IdP は試験用の偽の実装（FakeIdp・FakeSamlIdp）。実機は確認していない。
public sealed partial class BridgeFlowTests
{
    private const string SamlEntityB = "https://idp-b.example.test/realms/lab";
    private const string SamlSsoB = "http://127.0.0.1:9/sso-b";

    private static IdentityProviderOptions OidcEntry(FakeIdp idp, string id, string name, string prefix = "", string root = "http://localhost/")
    {
        idp.RegisteredRedirectUri = $"{root}account/oidc/{id}/callback";
        return new IdentityProviderOptions
        {
            Id = id, DisplayName = name, Protocol = "Oidc",
            Oidc = new OidcLoginOptions
            {
                Authority = idp.Authority, ClientId = FakeIdp.ClientId, ClientSecret = FakeIdp.ClientSecret,
                Match = new IdpMatchOptions { ValuePrefix = prefix }
            }
        };
    }

    private static IdentityProviderOptions SamlEntry(FakeSamlIdp idp, string id, string name, string prefix = "", string entityId = FakeSamlIdp.EntityId,
        string sso = FakeSamlIdp.SsoUrl)
        => new()
        {
            Id = id, DisplayName = name, Protocol = "Saml",
            Saml = new SamlLoginOptions
            {
                IdpEntityId = entityId, SingleSignOnUrl = sso, SigningCertificatePaths = [idp.CertificatePath],
                Match = new IdpMatchOptions { ValuePrefix = prefix }
            }
        };

    private static BridgeFactory MultiFactory(IdentityProviderOptions[] entries, string[]? modes = null, CapturingLogs? logs = null,
        Action<BridgeOptions>? configure = null, string issuer = "http://localhost/", bool subPath = false,
        Action<IServiceCollection>? services = null)
        => new(issuer: issuer, configure: o =>
        {
            o.LoginModes = [.. modes ?? [.. entries.Select(e => e.Protocol).Distinct()]];
            o.AllowIssuerSubPath = subPath;
            o.IdentityProviders = [.. entries];
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                AddTraceLogs(s, logs);
            }

            services?.Invoke(s);
        });

    private sealed record IdpScreen(string Page, string RequestTicket, List<(string Action, string Label)> Buttons);

    private static async Task<IdpScreen> IdpScreenAsync(HttpClient browser, string prefix = "")
    {
        var page = await PageAsync(browser, prefix.Length > 0 ? SubAuthorizationUrl(prefix) : AuthorizationUrl());
        var buttons = Regex.Matches(page, "<form method=\"get\" action=\"([^\"]+)\"[^>]*>.*?<button[^>]*>(.*?)</button>", RegexOptions.Singleline)
            .Select(m => (WebUtility.HtmlDecode(m.Groups[1].Value), WebUtility.HtmlDecode(m.Groups[2].Value.Trim()))).ToList();
        return new IdpScreen(page, Hidden(page, "requestTicket"), buttons);
    }

    private static string StartUrl(IdpScreen screen, string startPath) => startPath + "?culture=ja&requestTicket=" + Uri.EscapeDataString(screen.RequestTicket);

    // ボタンの開始 → IdP の応答（戻り先）まで。
    private static async Task<Uri> OidcLegAsync(HttpClient browser, string startUrl)
    {
        using var start = await browser.GetAsync(startUrl);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        using var idpHttp = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        using var fromIdp = await idpHttp.GetAsync(start.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, fromIdp.StatusCode);
        return fromIdp.Headers.Location!;
    }

    private static async Task<string> CallbackBodyAsync(HttpClient browser, Uri callback)
    {
        using var response = await browser.GetAsync(callback);
        if (response.StatusCode == HttpStatusCode.Redirect)
        {
            using var complete = await browser.GetAsync(response.Headers.Location);
            return WebUtility.HtmlDecode(await complete.Content.ReadAsStringAsync());
        }

        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    private static Uri OnPath(Uri callback, string path) => new UriBuilder(callback) { Path = path }.Uri;

    private static string SamlReply(FakeSamlIdp idp, FakeSamlIdp.Request request, string id, string issuer = FakeSamlIdp.EntityId, string nameId = "alice",
        string root = "http://localhost", IEnumerable<Claim>? extra = null)
    {
        var acs = $"{root}/account/saml/{id}/acs";
        return idp.Response(request.Id, nameId, audience: $"{root}/account/saml/{id}/metadata", destination: acs, issuer: issuer, extraClaims: extra,
            configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single().SubjectConfirmationData.Recipient = new Uri(acs));
    }

    private static async Task<FakeSamlIdp.Request> SamlLegAsync(HttpClient browser, string startUrl)
    {
        using var start = await browser.GetAsync(startUrl);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        return FakeSamlIdp.ReadRequest(start.Headers.Location!);
    }

    private static async Task<string> SamlAcsBodyAsync(HttpClient browser, string acsPath, string response, string relay)
    {
        using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = response, ["RelayState"] = relay });
        using var acs = await browser.PostAsync(acsPath, content);
        if (acs.StatusCode == HttpStatusCode.SeeOther)
        {
            using var complete = await browser.GetAsync(acs.Headers.Location);
            return WebUtility.HtmlDecode(await complete.Content.ReadAsStringAsync());
        }

        return WebUtility.HtmlDecode(await acs.Content.ReadAsStringAsync());
    }

    private static void SetLoginIds(BridgeFactory factory, string alice, string bob)
    {
        factory.ChangeUser("LoginId", alice, 1);
        factory.ChangeUser("LoginId", bob, 3);
    }

    [Fact]
    public async Task OIDCを2つ登録するとボタンが設定の順に並びそれぞれのIdPで通りMCPまで届く()
    {
        await using var idpA = await FakeIdp.StartAsync();
        await using var idpB = await FakeIdp.StartAsync();
        idpA.Subject = "alice";
        idpB.Subject = "bob";
        var logs = new CapturingLogs();
        using var factory = MultiFactory([OidcEntry(idpB, "beta", "Beta Corp", "b-"), OidcEntry(idpA, "alpha", "Alpha Corp", "a-")], logs: logs);
        SetLoginIds(factory, "a-alice", "b-bob");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        Assert.Equal(["/account/oidc/beta", "/account/oidc/alpha"], screen.Buttons.Select(b => b.Action));
        Assert.Contains("Beta Corp", screen.Buttons[0].Label);
        Assert.Contains("Alpha Corp", screen.Buttons[1].Label);

        var callbackA = await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/alpha"));
        Assert.Equal("/account/oidc/alpha/callback", callbackA.AbsolutePath);
        var bodyA = await CallbackBodyAsync(browser, callbackA);
        Assert.Contains("name=\"ticket\"", bodyA);
        Assert.Contains("alice", bodyA);
        await OidcMcpAsync(factory, browser, bodyA);
        Assert.Equal(["original-key"], factory.Upstream.Keys);

        using var second = factory.Browser();
        var screenB = await IdpScreenAsync(second);
        var bodyB = await CallbackBodyAsync(second, await OidcLegAsync(second, StartUrl(screenB, "/account/oidc/beta")));
        Assert.Contains("name=\"ticket\"", bodyB);
        Assert.Contains("bob", bodyB);

        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("ID alpha、", logText);
        Assert.Contains("ID beta、", logText);
    }

    [Fact]
    public async Task OIDCの対応付けは接頭辞で分かれ別のIdPの同じ値の人と取り違えない()
    {
        await using var idpA = await FakeIdp.StartAsync();
        await using var idpB = await FakeIdp.StartAsync();
        using var factory = MultiFactory([OidcEntry(idpA, "alpha", "Alpha", "a-"), OidcEntry(idpB, "beta", "Beta", "b-")]);
        SetLoginIds(factory, "a-alice", "b-bob");
        using var browser = factory.Browser();
        // A の IdP が bob を名乗っても、a-bob という利用者はいない（b-bob は B の IdP の人）。
        idpA.Subject = "bob";
        var screen = await IdpScreenAsync(browser);
        Assert.DoesNotContain("name=\"ticket\"", await CallbackBodyAsync(browser, await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/alpha"))));
        idpB.Subject = "alice";
        screen = await IdpScreenAsync(browser);
        Assert.DoesNotContain("name=\"ticket\"", await CallbackBodyAsync(browser, await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/beta"))));
    }

    [Fact]
    public async Task OIDCでAを始めてBの応答やCookieやstateを返しても受け付けない()
    {
        await using var idpA = await FakeIdp.StartAsync();
        await using var idpB = await FakeIdp.StartAsync();
        idpA.Subject = "alice";
        idpB.Subject = "bob";
        using var factory = MultiFactory([OidcEntry(idpA, "alpha", "Alpha", "a-"), OidcEntry(idpB, "beta", "Beta", "b-")]);
        SetLoginIds(factory, "a-alice", "b-bob");
        // A だけ始め、A の戻り先を B の戻り先へ付け替える。B の相関の Cookie が無い。
        using (var browser = factory.Browser())
        {
            var screen = await IdpScreenAsync(browser);
            var callbackA = await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/alpha"));
            Assert.DoesNotContain("name=\"ticket\"", await CallbackBodyAsync(browser, OnPath(callbackA, "/account/oidc/beta/callback")));
        }

        // A と B の両方を始め、B の IdP の正しい応答（コード・state）を A の戻り先へ返す。state は A の流れのものではない。
        using (var browser = factory.Browser())
        {
            var screen = await IdpScreenAsync(browser);
            var callbackA = await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/alpha"));
            var callbackB = await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/beta"));
            Assert.DoesNotContain("name=\"ticket\"", await CallbackBodyAsync(browser, OnPath(callbackB, "/account/oidc/alpha/callback")));
            Assert.DoesNotContain("name=\"ticket\"", await CallbackBodyAsync(browser, OnPath(callbackA, "/account/oidc/beta/callback")));
        }

        // 取り違えを防いだうえで、それぞれの正しい戻り先は通る。
        using var normal = factory.Browser();
        var normalScreen = await IdpScreenAsync(normal);
        Assert.Contains("name=\"ticket\"", await CallbackBodyAsync(normal, await OidcLegAsync(normal, StartUrl(normalScreen, "/account/oidc/beta"))));
    }

    [Fact]
    public async Task 存在しないIdは開始もコールバックもACSもメタデータも404()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var saml = new FakeSamlIdp();
        using var factory = MultiFactory([OidcEntry(idp, "alpha", "Alpha", "a-"), SamlEntry(saml, "sigma", "Sigma", "s-")]);
        using var browser = factory.Browser();
        foreach (var path in new[] { "/account/oidc/nope", "/account/oidc/nope/callback", "/account/saml/nope", "/account/saml/nope/metadata", "/account/oidc/sigma", "/account/saml/alpha" })
        {
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(path)).StatusCode);
        }

        using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = "x", ["RelayState"] = "y" });
        Assert.Equal(HttpStatusCode.NotFound, (await browser.PostAsync("/account/saml/nope/acs", content)).StatusCode);
    }

    [Fact]
    public async Task SAMLを2つ登録するとそれぞれのACSとメタデータで通りCookieはプロバイダーごとに分かれる()
    {
        using var idpA = new FakeSamlIdp();
        using var idpB = new FakeSamlIdp();
        var logs = new CapturingLogs();
        using var factory = MultiFactory([SamlEntry(idpA, "alpha", "Alpha Corp", "a-"), SamlEntry(idpB, "beta", "Beta Corp", "b-", SamlEntityB, SamlSsoB)], logs: logs);
        SetLoginIds(factory, "a-alice", "b-bob");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        Assert.Equal(["/account/saml/alpha", "/account/saml/beta"], screen.Buttons.Select(b => b.Action));

        var metadataA = await browser.GetStringAsync("/account/saml/alpha/metadata");
        Assert.Contains("entityID=\"http://localhost/account/saml/alpha/metadata\"", metadataA);
        Assert.Contains("http://localhost/account/saml/alpha/acs", metadataA);
        Assert.Contains("http://localhost/account/saml/beta/acs", await browser.GetStringAsync("/account/saml/beta/metadata"));

        using var startA = await browser.GetAsync(StartUrl(screen, "/account/saml/alpha"));
        var cookieA = Assert.Single(startA.Headers.GetValues("Set-Cookie"));
        Assert.Contains("McpBridge.Saml.alpha=", cookieA);
        Assert.Contains("path=/account/saml/alpha/acs", cookieA, StringComparison.OrdinalIgnoreCase);
        var requestA = FakeSamlIdp.ReadRequest(startA.Headers.Location!);
        Assert.Equal("http://localhost/account/saml/alpha/acs", requestA.AcsUrl);
        Assert.StartsWith(FakeSamlIdp.SsoUrl, startA.Headers.Location!.AbsoluteUri);

        var body = await SamlAcsBodyAsync(browser, "/account/saml/alpha/acs", SamlReply(idpA, requestA, "alpha", extra: [new Claim("mail", "secret.person@example.invalid")]), requestA.RelayState);
        Assert.Contains("name=\"ticket\"", body);
        await OidcMcpAsync(factory, browser, body);

        var requestB = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/beta"));
        Assert.Equal("http://localhost/account/saml/beta/acs", requestB.AcsUrl);
        var bodyB = await SamlAcsBodyAsync(browser, "/account/saml/beta/acs", SamlReply(idpB, requestB, "beta", SamlEntityB, "bob"), requestB.RelayState);
        Assert.Contains("name=\"ticket\"", bodyB);
        Assert.Contains("bob", bodyB);

        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("IdP の ID は alpha。", logText);
        Assert.Contains("IdP の ID は beta。", logText);
        Assert.DoesNotContain("secret.person", logText);
    }

    [Fact]
    public async Task SAMLでAを始めてBの応答や別のプロバイダーのCookieや要求IDを返しても受け付けない()
    {
        using var idpA = new FakeSamlIdp();
        using var idpB = new FakeSamlIdp();
        using var factory = MultiFactory([SamlEntry(idpA, "alpha", "Alpha", "a-"), SamlEntry(idpB, "beta", "Beta", "b-", SamlEntityB, SamlSsoB)]);
        SetLoginIds(factory, "a-alice", "b-bob");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        var requestA = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/alpha"));
        // A の要求の ID への、B として署名の正しい応答を、B の ACS へ。B の開始の Cookie が無い。
        var forB = SamlReply(idpB, requestA, "beta", SamlEntityB, "bob");
        Assert.DoesNotContain("name=\"ticket\"", await SamlAcsBodyAsync(browser, "/account/saml/beta/acs", forB, requestA.RelayState));
        // 同じ応答（B の署名）を A の ACS へ。A の IdP の署名ではなく、宛先も B のもの。
        Assert.DoesNotContain("name=\"ticket\"", await SamlAcsBodyAsync(browser, "/account/saml/alpha/acs", forB, requestA.RelayState));

        // B も始めたうえで、A の要求の ID に対する B の応答を B の ACS へ。B の流れの要求の ID ではない。
        var requestB = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/beta"));
        Assert.DoesNotContain("name=\"ticket\"", await SamlAcsBodyAsync(browser, "/account/saml/beta/acs", forB, requestB.RelayState));
        Assert.DoesNotContain("name=\"ticket\"", await SamlAcsBodyAsync(browser, "/account/saml/beta/acs", forB, requestA.RelayState));

        // A の Cookie の値を B の Cookie の名前へ付け替えて送る（Cookie の流用）。
        using var startA = await browser.GetAsync(StartUrl(screen, "/account/saml/alpha"));
        var cookieValue = Regex.Match(Assert.Single(startA.Headers.GetValues("Set-Cookie")), "McpBridge\\.Saml\\.alpha=([^;]+)").Groups[1].Value;
        var freshA = FakeSamlIdp.ReadRequest(startA.Headers.Location!);
        using var raw = factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        { BaseAddress = new Uri("http://localhost"), AllowAutoRedirect = false, HandleCookies = false });
        using var swapped = new HttpRequestMessage(HttpMethod.Post, "/account/saml/beta/acs")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = SamlReply(idpB, freshA, "beta", SamlEntityB, "bob"), ["RelayState"] = freshA.RelayState })
        };
        swapped.Headers.Add("Cookie", "McpBridge.Saml.beta=" + cookieValue);
        using var swappedResponse = await raw.SendAsync(swapped);
        Assert.NotEqual(HttpStatusCode.SeeOther, swappedResponse.StatusCode);
        Assert.DoesNotContain("name=\"ticket\"", WebUtility.HtmlDecode(await swappedResponse.Content.ReadAsStringAsync()));

        // 正しい組み合わせは通る。
        var good = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/alpha"));
        Assert.Contains("name=\"ticket\"", await SamlAcsBodyAsync(browser, "/account/saml/alpha/acs", SamlReply(idpA, good, "alpha"), good.RelayState));
    }

    [Fact]
    public async Task OIDCとSAMLの混在でも通り旧来のURLは使えずIdPごとのURLになる()
    {
        await using var oidc = await FakeIdp.StartAsync();
        using var saml = new FakeSamlIdp();
        oidc.Subject = "alice";
        using var factory = MultiFactory([SamlEntry(saml, "sigma", "Sigma", "s-"), OidcEntry(oidc, "omega", "Omega", "o-")]);
        SetLoginIds(factory, "o-alice", "s-bob");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        Assert.Equal(["/account/saml/sigma", "/account/oidc/omega"], screen.Buttons.Select(b => b.Action));
        Assert.Contains("name=\"ticket\"", await CallbackBodyAsync(browser, await OidcLegAsync(browser, StartUrl(screen, "/account/oidc/omega"))));
        var request = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/sigma"));
        var body = await SamlAcsBodyAsync(browser, "/account/saml/sigma/acs", SamlReply(saml, request, "sigma", nameId: "bob"), request.RelayState);
        Assert.Contains("name=\"ticket\"", body);
        // Saml の流れを、Oidc の ID のコールバックへ返しても通らない。旧来の単一の設定は未設定なので、旧来の URL は無い。
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/oidc/callback")).StatusCode);
    }

    [Fact]
    public async Task 有効な手段が1つのIdPだけなら画面を挟まずIdPへ進み併用ならボタンが並ぶ()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var only = MultiFactory([OidcEntry(idp, "alpha", "Alpha")]);
        using (var browser = only.Browser())
        {
            using var response = await browser.GetAsync(AuthorizationUrl());
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.StartsWith("/account/oidc/alpha?", response.Headers.Location!.OriginalString);
        }

        using var withApiKey = MultiFactory([OidcEntry(idp, "alpha", "Alpha")], modes: ["ApiKey", "Oidc"]);
        using var browser2 = withApiKey.Browser();
        var screen = await IdpScreenAsync(browser2);
        Assert.Contains("name=\"apiKey\"", screen.Page);
        Assert.Equal("/account/oidc/alpha", Assert.Single(screen.Buttons).Action);

        // IdP が 2 つなら、ほかの手段がなくても画面が出る。
        await using var second = await FakeIdp.StartAsync();
        using var two = MultiFactory([OidcEntry(idp, "alpha", "Alpha", "a-"), OidcEntry(second, "beta", "Beta", "b-")]);
        using var browser3 = two.Browser();
        using var page = await browser3.GetAsync(AuthorizationUrl());
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
    }

    [Fact]
    public async Task サブパス配置でも戻り先とACSとメタデータとCookieがPathBaseを含む()
    {
        await using var oidc = await FakeIdp.StartAsync();
        using var saml = new FakeSamlIdp();
        const string Root = "http://localhost/wrapper/";
        using var factory = MultiFactory([OidcEntry(oidc, "omega", "Omega", "o-", Root), SamlEntry(saml, "sigma", "Sigma", "s-")], issuer: Root, subPath: true);
        SetLoginIds(factory, "o-alice", "s-alice");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser, "/wrapper");
        Assert.Equal(["/wrapper/account/oidc/omega", "/wrapper/account/saml/sigma"], screen.Buttons.Select(b => b.Action));
        var callback = await OidcLegAsync(browser, StartUrl(screen, "/wrapper/account/oidc/omega"));
        Assert.Equal("/wrapper/account/oidc/omega/callback", callback.AbsolutePath);
        Assert.Contains("name=\"ticket\"", await CallbackBodyAsync(browser, callback));

        using var start = await browser.GetAsync(StartUrl(screen, "/wrapper/account/saml/sigma"));
        Assert.Contains("path=/wrapper/account/saml/sigma/acs", string.Join(";", start.Headers.GetValues("Set-Cookie")), StringComparison.OrdinalIgnoreCase);
        var request = FakeSamlIdp.ReadRequest(start.Headers.Location!);
        Assert.Equal("http://localhost/wrapper/account/saml/sigma/acs", request.AcsUrl);
        Assert.Equal("http://localhost/wrapper/account/saml/sigma/metadata", request.Issuer);
        var body = await SamlAcsBodyAsync(browser, "/wrapper/account/saml/sigma/acs", SamlReply(saml, request, "sigma", root: "http://localhost/wrapper"), request.RelayState);
        Assert.Contains("name=\"ticket\"", body);
    }

    [Fact]
    public async Task 監査ログにIdが残りクレームの値は残らない()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["email"] = "secret.person@example.invalid";
        var logs = new CapturingLogs();
        using var factory = MultiFactory([OidcEntry(idp, "alpha", "Alpha")], logs: logs);
        using var browser = factory.Browser();
        // 手段が 1 つだけなので、画面を挟まず IdP へ進む（開始の URL に要求の票が付く）。
        using var first = await browser.GetAsync(AuthorizationUrl());
        var body = await CallbackBodyAsync(browser, await OidcLegAsync(browser, first.Headers.Location!.OriginalString));
        Assert.Contains("name=\"ticket\"", body);
        await OidcMcpAsync(factory, browser, body);
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("ID alpha、UserId 1", logText);
        Assert.Contains("IdP 連携で認可コードを発行します", logText);
        Assert.DoesNotContain("secret.person", logText);
        Assert.DoesNotContain(FakeIdp.ClientSecret, logText);
    }

    // ---- 起動時検査 ----

    private static string StartupError(Func<BridgeFactory> make)
    {
        using var factory = make();
        return Assert.Throws<InvalidOperationException>(() => factory.Browser()).Message;
    }

    [Fact]
    public async Task 起動時にIdの形式と重複と予約語とProtocolと表示名とモードの不備を拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        await using var other = await FakeIdp.StartAsync();
        IdentityProviderOptions Entry(string id) => OidcEntry(idp, id, "X");
        foreach (var bad in new[] { "A", "a_b", "-a", "a-", "", new string('a', 33), "日本" })
        {
            Assert.Contains("Id は英小文字", StartupError(() => MultiFactory([Entry(bad)])));
        }

        foreach (var reserved in new[] { "callback", "complete", "acs", "metadata", "signed-out", "remote-signout", "oidc", "saml" })
        {
            Assert.Contains("予約", StartupError(() => MultiFactory([Entry(reserved)])));
        }

        Assert.Contains("重複", StartupError(() => MultiFactory([OidcEntry(idp, "a", "A"), OidcEntry(other, "a", "B", "b-")])));
        var noName = Entry("a");
        noName.DisplayName = "";
        Assert.Contains("DisplayName", StartupError(() => MultiFactory([noName])));
        var badProtocol = Entry("a");
        badProtocol.Protocol = "Ldap";
        Assert.Contains("Protocol", StartupError(() => MultiFactory([badProtocol], modes: ["Oidc"])));
        var mismatch = Entry("a");
        mismatch.Protocol = "Saml";
        Assert.Contains("Protocol と同じ名前", StartupError(() => MultiFactory([mismatch], modes: ["Oidc", "Saml"])));
        Assert.Contains("LoginModes", StartupError(() => MultiFactory([Entry("a")], modes: ["ApiKey"])));
        var noAuthority = Entry("a");
        noAuthority.Oidc!.Authority = "";
        Assert.Contains("IdentityProviders[a]", StartupError(() => MultiFactory([noAuthority])));
        using var saml = new FakeSamlIdp();
        var noEntity = SamlEntry(saml, "s", "S", entityId: "");
        Assert.Contains("IdentityProviders[s]", StartupError(() => MultiFactory([noEntity])));
    }

    [Fact]
    public async Task 起動時に同じIdPの二重登録を拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        Assert.Contains("二重に登録", StartupError(() => MultiFactory([OidcEntry(idp, "a", "A", "a-"), OidcEntry(idp, "b", "B", "b-")])));
        using var saml = new FakeSamlIdp();
        Assert.Contains("二重に登録", StartupError(() => MultiFactory([SamlEntry(saml, "a", "A", "a-"), SamlEntry(saml, "b", "B", "b-")])));
        var first = SamlEntry(saml, "a", "A", "a-");
        var second = SamlEntry(saml, "b", "B", "b-", SamlEntityB, SamlSsoB);
        first.Saml!.EntityId = second.Saml!.EntityId = "urn:example:wrapper";
        Assert.Contains("EntityId", StartupError(() => MultiFactory([first, second])));
    }

    [Fact]
    public async Task 同じ列で照合するIdPは接頭辞か共有の明示がなければ起動時に拒否する()
    {
        await using var idpA = await FakeIdp.StartAsync();
        await using var idpB = await FakeIdp.StartAsync();
        Assert.Contains("ValuePrefix", StartupError(() => MultiFactory([OidcEntry(idpA, "a", "A"), OidcEntry(idpB, "b", "B")])));
        Assert.Contains("ValuePrefix", StartupError(() => MultiFactory([OidcEntry(idpA, "a", "A", "x-"), OidcEntry(idpB, "b", "B")])));
        Assert.Contains("重なって", StartupError(() => MultiFactory([OidcEntry(idpA, "a", "A", "x-"), OidcEntry(idpB, "b", "B", "X-1")])));
        var shared = OidcEntry(idpA, "a", "A");
        shared.Oidc!.Match.AllowSharedColumn = true;
        Assert.Contains("混在", StartupError(() => MultiFactory([shared, OidcEntry(idpB, "b", "B", "b-")])));
        var both = OidcEntry(idpA, "a", "A", "a-");
        both.Oidc!.Match.AllowSharedColumn = true;
        Assert.Contains("AllowSharedColumn", StartupError(() => MultiFactory([both])));

        // 明示した共有、接頭辞つき、別の列は通る。
        var sharedA = OidcEntry(idpA, "a", "A");
        var sharedB = OidcEntry(idpB, "b", "B");
        sharedA.Oidc!.Match.AllowSharedColumn = sharedB.Oidc!.Match.AllowSharedColumn = true;
        using (var ok = MultiFactory([sharedA, sharedB]))
        {
            ok.Browser();
        }

        using (var prefixed = MultiFactory([OidcEntry(idpA, "a", "A", "a-"), OidcEntry(idpB, "b", "B", "b-")]))
        {
            prefixed.Browser();
        }

        var scimB = OidcEntry(idpB, "b", "B");
        scimB.Oidc!.Match.Column = IdpMatchOptions.ScimExternalIdColumn;
        using var columns = MultiFactory([OidcEntry(idpA, "a", "A"), scimB]);
        columns.Sql("ALTER TABLE Users ADD COLUMN ScimExternalId TEXT;");
        columns.Browser();
    }

    [Fact]
    public async Task APIキーモードのTotp必須では追加のIdPも2段階目を通らない経路として拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        var message = StartupError(() => MultiFactory([OidcEntry(idp, "a", "A")], modes: ["ApiKey", "Oidc"], configure: o => { o.Totp.Enabled = true; o.Totp.Required = true; }));
        Assert.False(string.IsNullOrEmpty(message));
        // 必須でなければ併用できる。
        using var ok = MultiFactory([OidcEntry(idp, "a", "A")], modes: ["ApiKey", "Oidc"], configure: o => o.Totp.Enabled = true);
        ok.Browser();
    }

    [Fact]
    public void 設定の生の値は未知の項目と型と構造の誤りを起動時に弾く()
    {
        static IConfiguration Config(params (string Key, string Value)[] items)
            => new ConfigurationBuilder().AddInMemoryCollection(items.ToDictionary(i => i.Key, i => (string?)i.Value)).Build();
        IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Id", "a"), ("IdentityProviders:0:DisplayName", "A"), ("IdentityProviders:0:Protocol", "Oidc"),
            ("IdentityProviders:0:Oidc:Authority", "https://idp.example/"), ("IdentityProviders:0:Oidc:Match:ValuePrefix", "a-")));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders", "x"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:first:Id", "a"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Idd", "a"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Oidc:Authorty", "https://idp.example/"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Oidc:TimeoutSeconds", "x"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Oidc:DisplayName", "x"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Saml:ClockSkewSeconds", "abc"))));
        Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Saml:Match:Colum", "LoginId"))));
        var ex = Assert.Throws<InvalidOperationException>(() => IdentityProvidersConfigCheck.Validate(Config(("IdentityProviders:0:Oidc:TimeoutSeconds", "secret-looking"))));
        Assert.DoesNotContain("secret-looking", ex.Message);
    }
}
