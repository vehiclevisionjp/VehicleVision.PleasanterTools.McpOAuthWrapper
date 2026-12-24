using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens.Saml2;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// SAML 連携ログインモード（#255）の試験。IdP は試験用の偽の実装（FakeSamlIdp。応答を ITfoxtec で組み立てて変更する）。
// 実機（Keycloak の SAML）の確認は _development/tests/saml-mode と _development/SAML連携モードの検証記録.md。
public sealed partial class BridgeFlowTests
{
    private const string SamlFailedMessage = "ログインを確認できませんでした";

    private static BridgeFactory SamlFactory(FakeSamlIdp idp, Action<BridgeOptions>? configure = null, CapturingLogs? logs = null, bool withApiKey = false,
        string issuer = "http://localhost/", bool subPath = false, Action<IServiceCollection>? services = null)
        => new(issuer: issuer, configure: o =>
        {
            o.LoginModes = withApiKey ? ["ApiKey", "Saml"] : ["Saml"];
            o.AllowIssuerSubPath = subPath;
            o.Saml.IdpEntityId = FakeSamlIdp.EntityId;
            o.Saml.SingleSignOnUrl = FakeSamlIdp.SsoUrl;
            o.Saml.SigningCertificatePaths = [idp.CertificatePath];
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                AddTraceLogs(s, logs);
            }

            services?.Invoke(s);
        });

    private sealed record SamlStart(FakeSamlIdp.Request Request, HttpResponseMessage Start, Uri IdpRedirect);

    // 認可要求 → ラッパーが IdP へ転送（AuthnRequest を作る）まで。ブラウザーの Cookie に開始の対応づけが入る。
    private static async Task<SamlStart> SamlBeginAsync(HttpClient browser, string authorizationUrl, string prefix = "")
    {
        using var first = await browser.GetAsync(prefix + authorizationUrl);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var start = await browser.GetAsync(first.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var redirect = start.Headers.Location!;
        return new SamlStart(FakeSamlIdp.ReadRequest(redirect), start, redirect);
    }

    // IdP の応答をブラウザーの POST で ACS へ渡し、完了の画面まで進める。
    private static async Task<(HttpResponseMessage Acs, string Body)> SamlPostAsync(HttpClient browser, string samlResponse, string relayState, string prefix = "")
    {
        using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = samlResponse, ["RelayState"] = relayState });
        var acs = await browser.PostAsync(prefix + "/account/saml/acs", content);
        if (acs.StatusCode == HttpStatusCode.SeeOther)
        {
            var complete = await browser.GetAsync(acs.Headers.Location);
            return (acs, WebUtility.HtmlDecode(await complete.Content.ReadAsStringAsync()));
        }

        return (acs, WebUtility.HtmlDecode(await acs.Content.ReadAsStringAsync()));
    }

    private static async Task<(HttpResponseMessage Acs, string Body)> SamlRunAsync(HttpClient browser, Func<FakeSamlIdp.Request, string> response,
        string prefix = "")
    {
        var begin = await SamlBeginAsync(browser, AuthorizationUrl(), prefix);
        return await SamlPostAsync(browser, response(begin.Request), begin.Request.RelayState, prefix);
    }

    private static bool ReachedSamlConsent(string body) => body.Contains("name=\"ticket\"");

    [Fact]
    public async Task SAMLのログインから同意トークンMCPまで通りNameIDと応答をどこにも残さない()
    {
        using var idp = new FakeSamlIdp();
        var logs = new CapturingLogs();
        using var factory = SamlFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        // 要求は、設定どおりの EntityID・ACS（公開 URL）・要求の ID を持ち、署名しない。IdP の SSO の URL へ向く。
        Assert.StartsWith(FakeSamlIdp.SsoUrl, begin.IdpRedirect.AbsoluteUri);
        Assert.Equal(FakeSamlIdp.Acs, begin.Request.AcsUrl);
        Assert.Equal(FakeSamlIdp.SpEntityId, begin.Request.Issuer);
        Assert.StartsWith("_", begin.Request.Id);
        Assert.False(begin.Request.ForceAuthn);
        Assert.DoesNotContain("Signature", begin.Request.RawXml);
        // 開始の Cookie: HttpOnly・SameSite・Path は ACS だけ。
        var setCookie = Assert.Single(begin.Start.Headers.GetValues("Set-Cookie"));
        Assert.Contains("McpBridge.Saml=", setCookie);
        Assert.Contains("httponly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/account/saml/acs", setCookie, StringComparison.OrdinalIgnoreCase);

        var encoded = idp.Response(begin.Request.Id, extraClaims: [new Claim("mail", "secret.person@example.invalid")]);
        var (acs, body) = await SamlPostAsync(browser, encoded, begin.Request.RelayState);
        Assert.Equal(HttpStatusCode.SeeOther, acs.StatusCode);
        Assert.StartsWith("/account/saml/complete?requestTicket=", acs.Headers.Location!.OriginalString);
        // 使用後の開始の Cookie は消える。
        Assert.Contains("McpBridge.Saml=", string.Join(";", acs.Headers.GetValues("Set-Cookie")));
        Assert.True(ReachedSamlConsent(body), body);
        Assert.Contains("alice", body);
        var payload = await OidcMcpAsync(factory, browser, body);
        Assert.Equal(["original-key"], factory.Upstream.Keys);

        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("SAML のログインを確認しました（UserId 1）", logText);
        // NameID 以外の属性の値は、どこにも出ない。RelayState と要求の ID は、IdP へ送る URL に載る値（フレームワークの転送のログは URL をそのまま記録する）だが、
        // 画面とトークンには出ない。
        Assert.False(logText.Contains("secret.person"), "log mail");
        foreach (var (name, secret) in new[] { ("mail", "secret.person"), ("relay", begin.Request.RelayState), ("id", begin.Request.Id) })
        {
            Assert.False(payload.Contains(secret), "token " + name);
            Assert.False(body.Contains(secret), "page " + name);
        }

        Assert.DoesNotContain(encoded, logText + body + payload);
        // KVS（Redis／Valkey）の構成では状態をファイルへ置かず、フォルダも作られない。ファイルがあるときだけ中身を確かめる。
        var stateDirectory = Path.Combine(factory.Root, "state");
        var stateFiles = Directory.Exists(stateDirectory) ? Directory.GetFiles(stateDirectory, "*", SearchOption.AllDirectories) : [];
        foreach (var file in stateFiles)
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            var content = Encoding.UTF8.GetString(bytes);
            Assert.DoesNotContain("secret.person", content);
            Assert.DoesNotContain(encoded[..40], content);
        }
    }

    [Fact]
    public async Task SAMLだけが有効なら入力欄のない画面を挟まずIdPへ進み併用ならボタンが並ぶ()
    {
        using var idp = new FakeSamlIdp();
        using (var factory = SamlFactory(idp, withApiKey: true))
        using (var browser = factory.Browser())
        {
            var page = await PageAsync(browser, AuthorizationUrl());
            Assert.Contains("name=\"apiKey\"", page);
            Assert.Matches("action=\"/account/saml\"", page);
        }

        using var only = SamlFactory(idp);
        using var onlyBrowser = only.Browser();
        using var redirect = await onlyBrowser.GetAsync(AuthorizationUrl());
        Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
        Assert.StartsWith("/account/saml?culture=", redirect.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task OIDCとSAMLを併用すると選ぶ画面を出す()
    {
        await using var oidc = await FakeIdp.StartAsync();
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o =>
        {
            o.LoginModes = ["Oidc", "Saml"];
            o.Oidc.Authority = oidc.Authority;
            o.Oidc.ClientId = FakeIdp.ClientId;
            o.Oidc.ClientSecret = FakeIdp.ClientSecret;
        });
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.Matches("action=\"/account/oidc\"", page);
        Assert.Matches("action=\"/account/saml\"", page);
    }

    [Fact]
    public async Task SAMLを有効にしなければ開始もACSも完了もメタデータも存在しない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/saml?requestTicket=x")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/saml/complete?requestTicket=x&ticket=y")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/saml/metadata")).StatusCode);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = "x", ["RelayState"] = "y" });
        Assert.Equal(HttpStatusCode.NotFound, (await browser.PostAsync("/account/saml/acs", form)).StatusCode);
        Assert.False(factory.Services.GetRequiredService<BridgeOptions>().UsesSamlLogin);
        Assert.Null(factory.Services.GetService<SamlIdpKeys>());
    }

    [Fact]
    public async Task SPのメタデータはEntityIDとACSと署名の要求を示す()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        var response = await browser.GetAsync("/account/saml/metadata");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith("application/samlmetadata+xml", response.Content.Headers.ContentType!.ToString());
        var xml = await response.Content.ReadAsStringAsync();
        Assert.Contains($"entityID=\"{FakeSamlIdp.SpEntityId}\"", xml);
        Assert.Contains($"Location=\"{FakeSamlIdp.Acs}\"", xml);
        Assert.Contains("WantAssertionsSigned=\"true\"", xml);
        Assert.Contains("AuthnRequestsSigned=\"false\"", xml);
        Assert.Contains("HTTP-POST", xml);
        // EntityId を設定すれば、メタデータにも要求の Issuer にも使う。
        using var named = SamlFactory(idp, o => o.Saml.EntityId = "urn:example:wrapper");
        using var namedBrowser = named.Browser();
        Assert.Contains("entityID=\"urn:example:wrapper\"", await (await namedBrowser.GetAsync("/account/saml/metadata")).Content.ReadAsStringAsync());
        Assert.Equal("urn:example:wrapper", (await SamlBeginAsync(namedBrowser, AuthorizationUrl())).Request.Issuer);
    }

    [Fact]
    public async Task サブパス配置ではACSとメタデータと戻り先と開始のCookieがPathBaseを含む()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, issuer: "http://localhost/wrapper/", subPath: true);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, SubAuthorizationUrl());
        Assert.Equal("http://localhost/wrapper/account/saml/acs", begin.Request.AcsUrl);
        Assert.Equal("http://localhost/wrapper/account/saml/metadata", begin.Request.Issuer);
        Assert.Contains("path=/wrapper/account/saml/acs", string.Join(";", begin.Start.Headers.GetValues("Set-Cookie")), StringComparison.OrdinalIgnoreCase);
        var encoded = idp.Response(begin.Request.Id, audience: "http://localhost/wrapper/account/saml/metadata", destination: "http://localhost/wrapper/account/saml/acs",
            configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single().SubjectConfirmationData.Recipient = new Uri("http://localhost/wrapper/account/saml/acs"));
        var (acs, body) = await SamlPostAsync(browser, encoded, begin.Request.RelayState, "/wrapper");
        Assert.StartsWith("/wrapper/account/saml/complete?", acs.Headers.Location!.OriginalString);
        Assert.True(ReachedSamlConsent(body), body);
        // ルート配置の宛先（PathBase なし）の応答は、サブパス配置では受け付けない。
        var bad = await SamlBeginAsync(browser, SubAuthorizationUrl());
        var (_, rejected) = await SamlPostAsync(browser, idp.Response(bad.Request.Id), bad.Request.RelayState, "/wrapper");
        Assert.False(ReachedSamlConsent(rejected));
        Assert.Contains(SamlFailedMessage, rejected);
    }

    [Fact]
    public async Task ForceReauthenticationならForceAuthnを付ける()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.ForceReauthentication = true);
        using var browser = factory.Browser();
        Assert.True((await SamlBeginAsync(browser, AuthorizationUrl())).Request.ForceAuthn);
    }

    // ---- 認証の新しさ（RequireRecentAuthentication。#332） ----

    private static Action<Saml2AuthnResponse> AuthnInstants(params DateTime[] instants) => r =>
    {
        var assertion = r.Saml2SecurityToken.Assertion;
        foreach (var existing in assertion.Statements.OfType<Saml2AuthenticationStatement>().ToList())
        {
            assertion.Statements.Remove(existing);
        }

        foreach (var instant in instants)
        {
            assertion.Statements.Add(new Saml2AuthenticationStatement(new Saml2AuthenticationContext(new Uri("urn:oasis:names:tc:SAML:2.0:ac:classes:Password")), instant));
        }
    };

    [Fact]
    public async Task 既定ではAuthnInstantを検証せず古くても通る()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.ForceReauthentication = true);
        using var browser = factory.Browser();
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id, configure: AuthnInstants(DateTime.UtcNow.AddHours(-3))))).Body));
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id, configure: AuthnInstants()))).Body));
    }

    [Fact]
    public async Task 有効にするとAuthnInstantが要求の発行より新しければ通り古い値や欠落や複数や未来は拒否する()
    {
        using var idp = new FakeSamlIdp();
        var logs = new CapturingLogs();
        using var factory = SamlFactory(idp, o => { o.Saml.ForceReauthentication = true; o.Saml.RequireRecentAuthentication = true; }, logs: logs);
        using var browser = factory.Browser();
        var now = DateTime.UtcNow;
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id, configure: AuthnInstants(DateTime.UtcNow)))).Body));
        // 時計のずれの範囲内（要求の発行の 30 秒前。許容は 60 秒）は通る。
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id, configure: AuthnInstants(DateTime.UtcNow.AddSeconds(-30))))).Body));

        var rejected = new (string Name, Action<Saml2AuthnResponse> Configure, string Category)[]
        {
            ("古い", AuthnInstants(now.AddHours(-3)), "saml_authn_instant_stale"),
            ("許容の外", AuthnInstants(DateTime.UtcNow.AddSeconds(-90)), "saml_authn_instant_stale"),
            ("AuthnStatement なし", AuthnInstants(), "saml_authn_instant_missing"),
            ("複数", AuthnInstants(DateTime.UtcNow, DateTime.UtcNow), "saml_authn_instant_ambiguous"),
            ("未来", AuthnInstants(DateTime.UtcNow.AddMinutes(10)), "saml_authn_instant_future")
        };
        foreach (var (name, configure, category) in rejected)
        {
            var result = await SamlRunAsync(browser, r => idp.Response(r.Id, configure: configure));
            Assert.False(ReachedSamlConsent(result.Body), name);
            Assert.Contains(SamlFailedMessage, result.Body);
            Assert.Contains(category, string.Join("\n", logs.Messages));
        }
    }

    [Fact]
    public async Task 追加のIdPでも認証の新しさを検証する()
    {
        using var idp = new FakeSamlIdp();
        var entry = SamlEntry(idp, "sigma", "Sigma", "a-");
        entry.Saml!.ForceReauthentication = entry.Saml.RequireRecentAuthentication = true;
        var logs = new CapturingLogs();
        using var other = new FakeSamlIdp();
        using var factory = MultiFactory([entry, SamlEntry(other, "beta", "Beta", "b-", SamlEntityB, SamlSsoB)], logs: logs);
        SetLoginIds(factory, "a-alice", "b-bob");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        async Task<string> RunAsync(params DateTime[] instants)
        {
            var request = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/sigma"));
            Assert.True(request.ForceAuthn);
            var acs = "http://localhost/account/saml/sigma/acs";
            var encoded = idp.Response(request.Id, audience: "http://localhost/account/saml/sigma/metadata", destination: acs, configure: r =>
            {
                r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single().SubjectConfirmationData.Recipient = new Uri(acs);
                AuthnInstants(instants)(r);
            });
            return await SamlAcsBodyAsync(browser, "/account/saml/sigma/acs", encoded, request.RelayState);
        }

        Assert.Contains("name=\"ticket\"", await RunAsync(DateTime.UtcNow));
        Assert.DoesNotContain("name=\"ticket\"", await RunAsync(DateTime.UtcNow.AddHours(-3)));
        Assert.Contains("saml_authn_instant_stale", string.Join("\n", logs.Messages));
    }

    [Fact]
    public void 認証の新しさの規則は基準時刻がなければ拒否し無効なら見ない()
    {
        var now = DateTime.UtcNow;
        var facts = Good(now) with { AuthnInstants = [now] };
        var strict = Expected with { RequireRecentAuthentication = true, RequestIssuedUtc = now };
        Assert.Null(SamlRules.Check(facts, strict, now));
        Assert.Contains("no_baseline", SamlRules.Check(facts, strict with { RequestIssuedUtc = null }, now));
        Assert.Contains("no_baseline", SamlRules.Check(facts, strict with { RequestIssuedUtc = default(DateTime) }, now));
        // 境界。要求の発行から許容幅を引いた時刻ちょうどは拒否し、1 秒後は通る。
        Assert.Contains("stale", SamlRules.Check(facts with { AuthnInstants = [now - Expected.ClockSkew] }, strict, now));
        Assert.Null(SamlRules.Check(facts with { AuthnInstants = [now - Expected.ClockSkew + TimeSpan.FromSeconds(1)] }, strict, now));
        Assert.Null(SamlRules.Check(facts with { AuthnInstants = null }, Expected, now));
    }

    [Fact]
    public void 認証の新しさはForceReauthenticationなしでは起動できず設定の型も検査する()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.RequireRecentAuthentication = true);
        Assert.Contains("ForceReauthentication", Assert.Throws<InvalidOperationException>(() => factory.CreateClient()).Message);
        var entry = SamlEntry(idp, "sigma", "Sigma", "a-");
        entry.Saml!.RequireRecentAuthentication = true;
        Assert.Contains("ForceReauthentication", StartupError(() => MultiFactory([entry])));
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Saml:RequireRecentAuthentication"] = "yes" }).Build();
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(config));
    }

    // ---- 拒否（署名・受け手・期限・対応）。どれも同じ「確認できませんでした」で、理由は内部ログにだけ分類で残す ----

    public static TheoryData<string, string> SamlRejections => new()
    {
        { "audience", "SecurityTokenInvalidAudienceException|宛先の制限（Audience）" },
        { "destination", "検証に失敗|宛先（Destination）" },
        { "recipient", "検証に失敗|受け手（Recipient）" },
        { "subject-inresponseto", "検証に失敗|主体の確認の要求との対応" },
        { "issuer", "検証に失敗|発行者" },
        { "expired", "SecurityTokenExpiredException|有効期限が切れている" },
        { "confirmation-expired", "検証に失敗|有効期限が切れている" },
        { "future", "SecurityTokenNotYetValidException|まだ有効ではない" },
        { "no-expiry", "検証に失敗|有効期限" },
        { "unsigned", "署名" },
        { "response-only-signed", "署名" },
        { "other-key", "署名" },
        { "tampered-nameid", "署名" },
        { "tampered-assertion-id", "署名" },
        { "other-request", "要求との対応" },
        { "second-assertion", "ちょうど 1 つ" },
        { "dtd", "XML として読めない" },
        { "garbage", "Base64" },
        { "encrypted", "暗号化" }
    };

    private static string Wrap(string xml)
    {
        // 署名された本物のアサーションの手前に、署名のない偽のアサーション（NameID が別人）を挿入する（署名ラッピング）。
        var start = xml.IndexOf("<saml:Assertion", StringComparison.Ordinal);
        var end = xml.IndexOf("</saml:Assertion>", StringComparison.Ordinal) + "</saml:Assertion>".Length;
        var real = xml[start..end];
        var forged = Regex.Replace(real, "<ds:Signature.*?</ds:Signature>", "", RegexOptions.Singleline).Replace(">alice<", ">bob<", StringComparison.Ordinal);
        return xml.Insert(start, forged);
    }

    [Theory]
    [MemberData(nameof(SamlRejections))]
    public async Task 署名や条件が正しくない応答は拒否し同意に進めない(string kind, string expectedReason)
    {
        using var idp = new FakeSamlIdp();
        using var other = new FakeSamlIdp("Other IdP");
        var logs = new CapturingLogs();
        using var factory = SamlFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var (acs, body) = await SamlRunAsync(browser, request => kind switch
        {
            "audience" => idp.Response(request.Id, audience: "urn:other:sp"),
            "destination" => idp.Response(request.Id, destination: "http://localhost/other/acs"),
            "recipient" => idp.Response(request.Id, configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single()
                .SubjectConfirmationData.Recipient = new Uri("http://localhost/other/acs")),
            "subject-inresponseto" => idp.Response(request.Id, configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single()
                .SubjectConfirmationData.InResponseTo = new Saml2Id("_other")),
            "issuer" => idp.Response(request.Id, configure: r => r.Issuer = "https://other.example.test"),
            "expired" => idp.Response(request.Id, configure: r =>
            {
                r.Saml2SecurityToken.Assertion.Conditions.NotBefore = DateTime.UtcNow.AddHours(-1);
                r.Saml2SecurityToken.Assertion.Conditions.NotOnOrAfter = DateTime.UtcNow.AddMinutes(-10);
            }),
            "confirmation-expired" => idp.Response(request.Id, configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single()
                .SubjectConfirmationData.NotOnOrAfter = DateTime.UtcNow.AddMinutes(-10)),
            "future" => idp.Response(request.Id, configure: r => r.Saml2SecurityToken.Assertion.Conditions.NotBefore = DateTime.UtcNow.AddMinutes(10)),
            "no-expiry" => idp.Response(request.Id, configure: r => r.Saml2SecurityToken.Assertion.Subject.SubjectConfirmations.Single()
                .SubjectConfirmationData.NotOnOrAfter = null),
            "unsigned" => idp.Response(request.Id, sign: false),
            "response-only-signed" => idp.Response(request.Id, signType: Saml2AuthnResponseSignTypes.SignResponse),
            "other-key" => idp.Response(request.Id, signer: other.Certificate),
            "tampered-nameid" => FakeSamlIdp.Edit(idp.Response(request.Id), x => x.Replace(">alice<", ">bob<", StringComparison.Ordinal)),
            "tampered-assertion-id" => FakeSamlIdp.Edit(idp.Response(request.Id), x => Regex.Replace(x, "(<saml:Assertion[^>]* ID=\")[^\"]+", "$1_evil")),
            "other-request" => idp.Response("_someone-elses-request"),
            "second-assertion" => FakeSamlIdp.Edit(idp.Response(request.Id), Wrap),
            "dtd" => FakeSamlIdp.Edit(idp.Response(request.Id), x => x.Replace("<samlp:Response", "<!DOCTYPE r [<!ENTITY e \"x\">]><samlp:Response", StringComparison.Ordinal)),
            "garbage" => "%%%not-base64%%%",
            "encrypted" => FakeSamlIdp.Edit(idp.Response(request.Id), x => x.Replace("<saml:Assertion", "<saml:EncryptedAssertion></saml:EncryptedAssertion><saml:Assertion", StringComparison.Ordinal)),
            _ => throw new InvalidOperationException(kind)
        });
        Assert.False(ReachedSamlConsent(body), kind + ": " + body);
        Assert.Contains(SamlFailedMessage, body);
        Assert.True(acs.StatusCode is HttpStatusCode.SeeOther or HttpStatusCode.BadRequest);
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("SAML のログインを拒否しました", logText);
        Assert.True(expectedReason.Split('|').Any(logText.Contains), kind + ": " + logText);
        // 乱数のトークン（Base64URL）に偶然 "bob" が含まれても失敗しないよう、独立した語としての NameID だけを探す。
        Assert.False(Regex.IsMatch(logText, "(?<![A-Za-z0-9_-])bob(?![A-Za-z0-9_-])"), logText);
        // 拒否した応答のあとに、上流（Pleasanter）への中継はない。
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 時計のずれは許容幅の内なら通り外なら拒否する()
    {
        using var idp = new FakeSamlIdp();
        // アサーションの条件（Conditions）だけを期限切れにする。ライブラリ自身も一定の幅を許すので、ラッパーの設定（ClockSkewSeconds）が効く範囲を確かめる。
        Action<Saml2AuthnResponse> expiredBy(int seconds) => r =>
        {
            r.Saml2SecurityToken.Assertion.Conditions.NotBefore = DateTime.UtcNow.AddMinutes(-10);
            r.Saml2SecurityToken.Assertion.Conditions.NotOnOrAfter = DateTime.UtcNow.AddSeconds(-seconds);
        };
        var logs = new CapturingLogs();
        using var wide = SamlFactory(idp, o => o.Saml.ClockSkewSeconds = 120, logs);
        using var wideBrowser = wide.Browser();
        // 30 秒前に切れた応答は、許容幅 120 秒の内。
        var inside = await SamlRunAsync(wideBrowser, r => idp.Response(r.Id, configure: expiredBy(30)));
        Assert.True(ReachedSamlConsent(inside.Body), string.Join("\n", logs.Messages.Where(m => m.Contains("SAML"))));
        // 150 秒前に切れた応答は、許容幅の外（ラッパーの規則が拒否する）。
        var outside = await SamlRunAsync(wideBrowser, r => idp.Response(r.Id, configure: expiredBy(150)));
        Assert.False(ReachedSamlConsent(outside.Body));
        Assert.Contains("アサーションの有効期限が切れている", string.Join("\n", logs.Messages));
        // 許容幅を 0 にすれば、30 秒前に切れた応答も拒否する。
        using var strict = SamlFactory(idp, o => o.Saml.ClockSkewSeconds = 0);
        using var strictBrowser = strict.Browser();
        Assert.False(ReachedSamlConsent((await SamlRunAsync(strictBrowser, r => idp.Response(r.Id, configure: expiredBy(30)))).Body));
        // 未来の NotBefore（IdP の時計が進んでいる）も、許容幅で判定する。
        Action<Saml2AuthnResponse> notBefore(int seconds) => r => r.Saml2SecurityToken.Assertion.Conditions.NotBefore = DateTime.UtcNow.AddSeconds(seconds);
        Assert.True(ReachedSamlConsent((await SamlRunAsync(wideBrowser, r => idp.Response(r.Id, configure: notBefore(60)))).Body));
        Assert.False(ReachedSamlConsent((await SamlRunAsync(wideBrowser, r => idp.Response(r.Id, configure: notBefore(180)))).Body));
    }

    [Fact]
    public async Task 同じ応答の再送は拒否し一度通った応答は使い捨てになる()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        var encoded = idp.Response(begin.Request.Id);
        var first = await SamlPostAsync(browser, encoded, begin.Request.RelayState);
        Assert.True(ReachedSamlConsent(first.Body), first.Body);
        // 使用後は開始の Cookie が消えているので、同じブラウザーで再送しても通らない。
        var replay = await SamlPostAsync(browser, encoded, begin.Request.RelayState);
        Assert.False(ReachedSamlConsent(replay.Body));
        // 開始の Cookie を盗んだ想定（Cookie を付け直して再送）でも、要求の ID は 1 回だけ使えるので通らない。
        using var thief = factory.Browser();
        using var cookieRequest = new HttpRequestMessage(HttpMethod.Post, "/account/saml/acs")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = encoded, ["RelayState"] = begin.Request.RelayState })
        };
        cookieRequest.Headers.Add("Cookie", string.Join("; ", begin.Start.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0])));
        using var stolen = await thief.SendAsync(cookieRequest);
        Assert.Equal(HttpStatusCode.SeeOther, stolen.StatusCode);
        var page = WebUtility.HtmlDecode(await (await thief.GetAsync(stolen.Headers.Location)).Content.ReadAsStringAsync());
        Assert.False(ReachedSamlConsent(page));
        Assert.Contains(SamlFailedMessage, page);
    }

    [Fact]
    public async Task 偽の応答を送られても本人の開始のCookieは消えず後の正しい応答で通る()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());

        // 他のサイトから、本人のブラウザーで偽の POST を送らせる（RelayState を知らない）。
        var forged = await SamlPostAsync(browser, idp.Response(begin.Request.Id), "forged-relay");
        Assert.False(ReachedSamlConsent(forged.Body));
        var forgedCookies = forged.Acs.Headers.TryGetValues("Set-Cookie", out var values) ? string.Join(";", values) : string.Empty;
        Assert.DoesNotContain("McpBridge.Saml=", forgedCookies);

        // 本人の正しい応答は、その後も通る（開始の Cookie が消されていない）。
        var genuine = await SamlPostAsync(browser, idp.Response(begin.Request.Id), begin.Request.RelayState);
        Assert.True(ReachedSamlConsent(genuine.Body), genuine.Body);
    }

    [Fact]
    public async Task 再生防止の印は開始のCookieの寿命より長く残る()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        var (_, body) = await SamlPostAsync(browser, idp.Response(begin.Request.Id), begin.Request.RelayState);
        Assert.True(ReachedSamlConsent(body), body);

        // KVS 構成では状態を SQLite へ置かない。この確認は SQLite 構成だけで行う（KVS の寿命は同じ引数で渡している）。
        var dbPath = Path.Combine(factory.Root, "state", "oauth.db");
        if (!File.Exists(dbPath))
        {
            return;
        }

        using var db = new SqliteConnection($"Data Source={dbPath};Pooling=False");
        await db.OpenAsync();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT ExpiresAt FROM PendingConsents WHERE Id LIKE 'saml:%'";
        var expiresAt = DateTime.Parse((string)(await cmd.ExecuteScalarAsync())!, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal);
        // 開始の Cookie は 15 分。印はそれより長く残らなければ、5 分より後の再送が通りうる。
        Assert.True(expiresAt > DateTime.UtcNow.AddMinutes(15), expiresAt.ToString("O"));
    }

    [Fact]
    public async Task IdP起点や別のブラウザーや別の開始の応答は通さない()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        var encoded = idp.Response(begin.Request.Id);

        // 開始していないブラウザー（Cookie なし）。IdP 起点（要求のない応答）も同じ。
        using var stranger = factory.Browser();
        var noCookie = await SamlPostAsync(stranger, encoded, begin.Request.RelayState);
        Assert.Equal(HttpStatusCode.BadRequest, noCookie.Acs.StatusCode);
        Assert.DoesNotContain("name=\"ticket\"", noCookie.Body);
        var unsolicited = await SamlPostAsync(stranger, idp.Response("_unsolicited"), "x");
        Assert.Equal(HttpStatusCode.BadRequest, unsolicited.Acs.StatusCode);

        // RelayState が違う。
        var wrongRelay = await SamlPostAsync(browser, encoded, "wrong");
        Assert.False(ReachedSamlConsent(wrongRelay.Body));
        Assert.Contains(SamlFailedMessage, wrongRelay.Body);

        // RelayState が欠ける。
        var begin2 = await SamlBeginAsync(browser, AuthorizationUrl());
        using var missing = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = idp.Response(begin2.Request.Id) });
        var missingResult = await browser.PostAsync("/account/saml/acs", missing);
        Assert.Equal(HttpStatusCode.SeeOther, missingResult.StatusCode);
        Assert.DoesNotContain("name=\"ticket\"", WebUtility.HtmlDecode(await (await browser.GetAsync(missingResult.Headers.Location)).Content.ReadAsStringAsync()));

        // 別の開始（2 回目の開始が Cookie を置き換える）の要求の ID と応答の InResponseTo が違えば通らない。
        var begin3 = await SamlBeginAsync(browser, AuthorizationUrl());
        var old = await SamlPostAsync(browser, idp.Response(begin2.Request.Id), begin3.Request.RelayState);
        Assert.False(ReachedSamlConsent(old.Body));
    }

    [Fact]
    public async Task 改ざんした開始のCookieや壊れた入力でも例外を外へ出さない()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        using var browser = factory.Browser();
        foreach (var value in new[] { "garbage", new string('A', 5000), "x" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/account/saml/acs")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = "x", ["RelayState"] = "y" })
            };
            request.Headers.Add("Cookie", "McpBridge.Saml=" + value);
            using var response = await browser.SendAsync(request);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        // フォームでない・大きすぎる本文。
        using var json = new StringContent("{}", Encoding.UTF8, "application/json");
        Assert.NotEqual(HttpStatusCode.OK, (await browser.PostAsync("/account/saml/acs", json)).StatusCode);
        using var huge = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = new string('A', 400_000), ["RelayState"] = "y" });
        Assert.NotEqual(HttpStatusCode.OK, (await browser.PostAsync("/account/saml/acs", huge)).StatusCode);
    }

    // ---- 利用者の対応付け（共通の層。未登録は拒否し、作らない） ----

    [Fact]
    public async Task SAMLでは未登録の利用者は拒否し利用者を作らない()
    {
        using var idp = new FakeSamlIdp();
        var logs = new CapturingLogs();
        using var factory = SamlFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var before = CountUsers(factory);
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id, nameId: "nobody"));
        Assert.False(ReachedSamlConsent(body));
        Assert.Contains(SamlFailedMessage, body);
        Assert.Equal(before, CountUsers(factory));
        Assert.DoesNotContain("nobody", string.Join("\n", logs.Messages));
        Assert.Contains("Users に一意に対応する行がない", string.Join("\n", logs.Messages));
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2020-01-01 00:00:00")]
    [InlineData("UserSettings", "{\"DisableApi\":true}")]
    public async Task 無効ロック期限切れAPI禁止の利用者は拒否する(string column, string value)
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        factory.ChangeUser(column, value);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id));
        Assert.False(ReachedSamlConsent(body));
        Assert.Contains(SamlFailedMessage, body);
        Assert.DoesNotContain("original-key", body);
    }

    [Fact]
    public async Task SAMLではAPIキー未発行の利用者に発行の案内を出す()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp);
        factory.ChangeUser("ApiKey", "", 3);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id, nameId: "bob"));
        Assert.False(ReachedSamlConsent(body));
        Assert.Contains("API キーが未発行です", body);
    }

    [Fact]
    public async Task 許可拒否リストの拒否は同意の前で止め許可リストに入った利用者は通る()
    {
        using var idp = new FakeSamlIdp();
        var logs = new CapturingLogs();
        using (var denied = SamlFactory(idp, o => o.ConnectionAccess.Deny.UserIds = [1], logs))
        using (var browser = denied.Browser())
        {
            var (_, body) = await SamlRunAsync(browser, r => idp.Response(r.Id));
            Assert.False(ReachedSamlConsent(body));
            Assert.Contains(DeniedMessage, body);
            Assert.Contains("許可・拒否リストにより接続を拒否しました（地点 consent、モード Saml", string.Join("\n", logs.Messages));
        }

        using var allowOnly = SamlFactory(idp, o => o.ConnectionAccess.Allow.UserIds = [3]);
        using var allowBrowser = allowOnly.Browser();
        Assert.False(ReachedSamlConsent((await SamlRunAsync(allowBrowser, r => idp.Response(r.Id))).Body));
        Assert.True(ReachedSamlConsent((await SamlRunAsync(allowBrowser, r => idp.Response(r.Id, nameId: "bob"))).Body));
    }

    [Fact]
    public async Task 属性を指定すればその属性で対応付け複数値や欠落は拒否する()
    {
        using var idp = new FakeSamlIdp();
        using var factory = SamlFactory(idp, o => o.Saml.MatchAttribute = "employeeNumber");
        factory.Sql("INSERT INTO Users VALUES (1, 20, 'E-100', 'x', 'emp-key', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var browser = factory.Browser();
        // NameID が alice でも、対応付けには属性だけを使う。
        var ok = await SamlRunAsync(browser, r => idp.Response(r.Id, nameId: "alice", extraClaims: [new Claim("employeeNumber", "E-100")]));
        Assert.True(ReachedSamlConsent(ok.Body), ok.Body);
        Assert.Contains("E-100", ok.Body);
        // 属性がない（NameID の alice は登録済みだが使わない）。
        Assert.False(ReachedSamlConsent((await SamlRunAsync(browser, r => idp.Response(r.Id, nameId: "alice"))).Body));
        // 同じ属性が複数値（どれかを選ぶとなりすましの余地がある）。
        var many = await SamlRunAsync(browser, r => idp.Response(r.Id, extraClaims: [new Claim("employeeNumber", "E-100"), new Claim("employeeNumber", "alice")]));
        Assert.False(ReachedSamlConsent(many.Body));
        // 同じ値の重複は 1 つとして数える。
        var same = await SamlRunAsync(browser, r => idp.Response(r.Id, extraClaims: [new Claim("employeeNumber", "E-100"), new Claim("employeeNumber", "E-100")]));
        Assert.True(ReachedSamlConsent(same.Body), same.Body);
    }

    [Fact]
    public async Task メールの先頭だけでの照合を選べ指定しなければ完全一致()
    {
        using var idp = new FakeSamlIdp();
        using var strip = SamlFactory(idp, o => o.Saml.Match.StripEmailDomain = true);
        using var stripBrowser = strip.Browser();
        Assert.True(ReachedSamlConsent((await SamlRunAsync(stripBrowser, r => idp.Response(r.Id, nameId: "alice@example.test"))).Body));
        using var exact = SamlFactory(idp);
        using var exactBrowser = exact.Browser();
        Assert.False(ReachedSamlConsent((await SamlRunAsync(exactBrowser, r => idp.Response(r.Id, nameId: "alice@example.test"))).Body));
    }

    // ---- IdP の証明書・メタデータ・設定の検査 ----

    [Fact]
    public async Task 証明書を複数並べると旧と新のどちらの署名でも通る()
    {
        using var current = new FakeSamlIdp("Current");
        using var next = new FakeSamlIdp("Next");
        using var factory = SamlFactory(current, o => o.Saml.SigningCertificatePaths = [current.CertificatePath, next.CertificatePath]);
        using var browser = factory.Browser();
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => current.Response(r.Id))).Body));
        Assert.True(ReachedSamlConsent((await SamlRunAsync(browser, r => current.Response(r.Id, signer: next.Certificate))).Body));
    }

    [Fact]
    public void 起動時に設定の誤りを弾く()
    {
        using var idp = new FakeSamlIdp();
        using var expired = new FakeSamlIdp("Expired", DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-1));
        BridgeFactory Make(Action<BridgeOptions> configure) => new(configure: o =>
        {
            o.LoginModes = ["Saml"];
            o.Saml.IdpEntityId = FakeSamlIdp.EntityId;
            o.Saml.SingleSignOnUrl = FakeSamlIdp.SsoUrl;
            o.Saml.SigningCertificatePaths = [idp.CertificatePath];
            configure(o);
        });
        using (var ok = Make(_ => { }))
        using (ok.CreateClient())
        {
        }

        var cases = new (string Name, Action<BridgeOptions> Configure)[]
        {
            ("IdpEntityId なし", o => o.Saml.IdpEntityId = ""),
            ("SingleSignOnUrl が HTTP（非ループバック）", o => o.Saml.SingleSignOnUrl = "http://idp.example.test/sso"),
            ("SingleSignOnUrl なし", o => o.Saml.SingleSignOnUrl = ""),
            ("証明書なし", o => o.Saml.SigningCertificatePaths = []),
            ("証明書のファイルなし", o => o.Saml.SigningCertificatePaths = ["Z:\\none.cer"]),
            ("期限切れの証明書だけ", o => o.Saml.SigningCertificatePaths = [expired.CertificatePath]),
            ("メタデータと静的な設定の併用", o => o.Saml.IdpMetadataUrl = "https://idp.example.test/metadata"),
            ("メタデータが HTTP（非ループバック）", o => { o.Saml.SingleSignOnUrl = ""; o.Saml.SigningCertificatePaths = []; o.Saml.IdpMetadataUrl = "http://idp.example.test/m"; }),
            ("属性名が不正", o => o.Saml.MatchAttribute = "a b"),
            ("許容幅が範囲外", o => o.Saml.ClockSkewSeconds = 301),
            ("更新間隔が範囲外", o => o.Saml.AutomaticRefreshMinutes = 1),
            ("照合の列が不正", o => o.Saml.Match.Column = "Email"),
            ("DisplayName が長い", o => o.Saml.DisplayName = new string('x', 65))
        };
        foreach (var (name, configure) in cases)
        {
            using var factory = Make(configure);
            Assert.True(Record.Exception(() => factory.CreateClient()) is not null, name);
        }
    }

    [Fact]
    public void 設定の生の値は綴りや型の誤りを起動時に弾く()
    {
        static IConfiguration Config(params (string Key, string Value)[] items)
            => new ConfigurationBuilder().AddInMemoryCollection(items.ToDictionary(i => i.Key, i => (string?)i.Value)).Build();
        SamlConfigCheck.Validate(Config(("Saml:IdpEntityId", "x"), ("Saml:SigningCertificatePaths:0", "a.cer"), ("Saml:Match:Column", "LoginId"), ("Saml:ClockSkewSeconds", "30")));
        var typo = Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:ClockSkew", "30"))));
        Assert.Contains("Saml:ClockSkew は未知の項目", typo.Message);
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:ClockSkewSeconds", "abc"))));
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:ForceReauthentication", "yes"))));
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:SigningCertificatePaths", "a.cer"))));
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:Match:Colum", "LoginId"))));
        Assert.Throws<InvalidOperationException>(() => SamlConfigCheck.Validate(Config(("Saml:Match:CaseInsensitive", "maybe"))));
    }

    // ---- 純粋な規則（SamlRules）の単体 ----

    private static readonly SamlExpectation Expected = new(FakeSamlIdp.EntityId, FakeSamlIdp.SpEntityId, FakeSamlIdp.Acs, "_req", TimeSpan.FromSeconds(60));

    private static SamlAssertionFacts Good(DateTime now) => new(
        SamlRules.SuccessStatus, FakeSamlIdp.EntityId, FakeSamlIdp.EntityId, FakeSamlIdp.Acs, "_req", "_a1", true, now.AddMinutes(-1), now.AddMinutes(5),
        [[FakeSamlIdp.SpEntityId]], [new SamlConfirmationFacts(SamlRules.BearerMethod, FakeSamlIdp.Acs, "_req", null, now.AddMinutes(5))],
        "alice", [new SamlAttributeFacts("mail", ["a@example.test"])]);

    [Fact]
    public void 規則は正しい事実を通し一つでも欠ければ理由を返す()
    {
        var now = DateTime.UtcNow;
        var good = Good(now);
        Assert.Null(SamlRules.Check(good, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { StatusCode = "urn:oasis:names:tc:SAML:2.0:status:Responder" }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { AssertionSigned = false }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { AssertionId = null }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { Destination = null }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { ResponseInResponseTo = null }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { AudienceRestrictions = [] }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { AudienceRestrictions = [[FakeSamlIdp.SpEntityId], ["urn:other"]] }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { Confirmations = [] }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { Confirmations = [good.Confirmations[0], good.Confirmations[0]] }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { Confirmations = [good.Confirmations[0] with { Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key" }] }, Expected, now));
        // 応答の発行者は省略できるが、あれば一致させる。
        Assert.Null(SamlRules.Check(good with { ResponseIssuer = null }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { ResponseIssuer = "urn:other" }, Expected, now));
        // 時刻の境界。期限ちょうど（許容幅の外）は拒否する。
        Assert.NotNull(SamlRules.Check(good with { NotOnOrAfter = now - Expected.ClockSkew }, Expected, now));
        Assert.Null(SamlRules.Check(good with { NotOnOrAfter = now - Expected.ClockSkew + TimeSpan.FromSeconds(1) }, Expected, now));
        Assert.NotNull(SamlRules.Check(good with { NotBefore = now + Expected.ClockSkew + TimeSpan.FromSeconds(1) }, Expected, now));
    }

    [Fact]
    public void 対応付けの値は属性名の指定がなければNameIDで指定があればその属性だけ()
    {
        var facts = Good(DateTime.UtcNow) with { Attributes = [new SamlAttributeFacts("emp", ["1", "2"]), new SamlAttributeFacts("emp", ["3"]), new SamlAttributeFacts("other", ["9"])] };
        Assert.Equal(["alice"], SamlRules.MatchValues(facts, ""));
        Assert.Equal(["1", "2", "3"], SamlRules.MatchValues(facts, "emp"));
        Assert.Empty(SamlRules.MatchValues(facts, "none"));
        Assert.Empty(SamlRules.MatchValues(facts with { NameId = null }, ""));
    }

    [Fact]
    public void メタデータの解析はEntityIDの一致と署名用の証明書とHTTPRedirectを要求する()
    {
        using var idp = new FakeSamlIdp();
        var (sso, certificates, failure) = SamlRules.ParseMetadata(idp.MetadataXml(), FakeSamlIdp.EntityId);
        Assert.Null(failure);
        Assert.Equal(FakeSamlIdp.SsoUrl, sso);
        Assert.Single(certificates);
        Assert.NotNull(SamlRules.ParseMetadata(idp.MetadataXml(entityId: "urn:other"), FakeSamlIdp.EntityId).Failure);
        Assert.NotNull(SamlRules.ParseMetadata("<x/>", FakeSamlIdp.EntityId).Failure);
        Assert.NotNull(SamlRules.ParseMetadata("<!DOCTYPE a [<!ENTITY b \"c\">]><a/>", FakeSamlIdp.EntityId).Failure);
        Assert.NotNull(SamlRules.ParseMetadata(idp.MetadataXml().Replace("HTTP-Redirect", "HTTP-POST"), FakeSamlIdp.EntityId).Failure);
        Assert.NotNull(SamlRules.ParseMetadata(idp.MetadataXml().Replace("use=\"signing\"", "use=\"encryption\""), FakeSamlIdp.EntityId).Failure);
    }
}
