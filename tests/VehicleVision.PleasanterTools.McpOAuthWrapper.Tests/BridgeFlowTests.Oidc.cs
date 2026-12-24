using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// IdP 連携モード（OIDC。#214）の試験。IdP は試験用の最小の実装（FakeIdp）で、実機（Keycloak）の確認は _development/tests/idp-mode で行う。
public sealed partial class BridgeFlowTests
{
    private const string OidcFailedMessage = "ログインを確認できませんでした";

    private static BridgeFactory OidcFactory(FakeIdp idp, Action<BridgeOptions>? configure = null, CapturingLogs? logs = null,
        string issuer = "http://localhost/", bool withApiKey = false, bool subPath = false, Action<IServiceCollection>? services = null)
    {
        idp.RegisteredRedirectUri = issuer + "account/oidc/callback";
        return new BridgeFactory(issuer: issuer, configure: o =>
        {
            o.LoginModes = withApiKey ? ["ApiKey", "Oidc"] : ["Oidc"];
            o.AllowIssuerSubPath = subPath;
            o.Oidc.Authority = idp.Authority;
            o.Oidc.ClientId = FakeIdp.ClientId;
            o.Oidc.ClientSecret = FakeIdp.ClientSecret;
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                AddTraceLogs(s, logs);
            }

            services?.Invoke(s);
        });
    }

    private sealed record OidcResult(string Body, HttpStatusCode CallbackStatus, Uri? Callback, HttpResponseMessage? Start)
    {
        public bool ReachedConsent => Body.Contains("name=\"ticket\"");
    }

    // 認可要求 → ラッパーが IdP へ転送 → IdP の応答（戻り先）→ ラッパーのコールバック → 完了の画面、まで進める。
    private static async Task<OidcResult> OidcRunAsync(HttpClient browser, string authorizationUrl, Func<Uri, Uri>? tamper = null,
        FakeIdp? idpForFollow = null, bool followComplete = true)
    {
        using var first = await browser.GetAsync(authorizationUrl);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var start = await browser.GetAsync(first.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        using var idpHttp = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        using var fromIdp = await idpHttp.GetAsync(start.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, fromIdp.StatusCode);
        var callback = fromIdp.Headers.Location!;
        if (tamper is not null)
        {
            callback = tamper(callback);
        }

        var response = await browser.GetAsync(callback);
        if (response.StatusCode == HttpStatusCode.Redirect && followComplete)
        {
            var complete = await browser.GetAsync(response.Headers.Location);
            return new OidcResult(WebUtility.HtmlDecode(await complete.Content.ReadAsStringAsync()), response.StatusCode, callback, start);
        }

        return new OidcResult(WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync()), response.StatusCode, callback, start);
    }

    private static async Task<string> OidcMcpAsync(BridgeFactory factory, HttpClient browser, string consent)
    {
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = await token.Content.ReadAsStringAsync();
        var access = System.Text.Json.JsonDocument.Parse(payload).RootElement.GetProperty("access_token").GetString()!;
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        return payload;
    }

    [Fact]
    public async Task OIDCのログインから同意トークンMCPまで通りクレームとトークンをどこにも残さない()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["email"] = "secret.person@example.invalid";
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent, result.Body);
        Assert.Contains("alice", result.Body);
        var payload = await OidcMcpAsync(factory, browser, result.Body);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        // 認可コード + PKCE（S256）・nonce・state・登録どおりの戻り先、トークン交換にもシークレットと検証値。
        var authorize = Assert.Single(idp.AuthorizeRequests);
        Assert.Equal("S256", authorize["code_challenge_method"]);
        Assert.Equal("http://localhost/account/oidc/callback", authorize["redirect_uri"]);
        Assert.Equal("code", authorize["response_type"]);
        Assert.Equal("openid", authorize["scope"]);
        Assert.False(string.IsNullOrEmpty(authorize["nonce"]));
        Assert.False(string.IsNullOrEmpty(authorize["state"]));
        Assert.True(Assert.Single(idp.TokenRequests).ContainsKey("code_verifier"));
        // ログ・同意の画面・クライアントへのトークン・OAuth の状態に、クレームの値・ID トークン・IdP のトークン・シークレットが残らない。
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        var secrets = new[] { "secret.person", "idp-access-token-value", FakeIdp.ClientSecret, "eyJhbGciOiJSUzI1NiIs" /* IdP の ID トークン（RS256）の先頭 */ };
        for (var i = 0; i < secrets.Length; i++)
        {
            Assert.False(logText.Contains(secrets[i]), $"log {i}");
            Assert.False(result.Body.Contains(secrets[i]), $"page {i}");
            Assert.False(payload.Contains(secrets[i]), $"token {i}");
        }

        // 認可要求の URL に載る state・nonce は、ラッパー自身のログ（Information）には出さない。同意の画面とトークンにも含めない。
        // （フレームワークの Trace ログは URL をそのまま記録するため、本番では Microsoft.AspNetCore.Authentication を Warning 以上にする。）
        Assert.DoesNotContain(authorize["nonce"], result.Body + payload);
        Assert.DoesNotContain(authorize["state"], result.Body + payload);
        Assert.Contains("OIDC のログインを確認しました", logText);
        var stateDirectory = Path.Combine(factory.Root, "state");
        var stateFiles = Directory.Exists(stateDirectory) ? Directory.GetFiles(stateDirectory, "*", SearchOption.AllDirectories) : [];
        foreach (var file in stateFiles)
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            var content = Encoding.UTF8.GetString(bytes);
            Assert.DoesNotContain("secret.person", content);
            Assert.DoesNotContain("idp-access-token-value", content);
            Assert.DoesNotContain(FakeIdp.ClientSecret, content);
        }
    }

    [Fact]
    public async Task OIDCだけが有効なら入力欄のない画面を挟まずIdPへ進み併用ならボタンが並ぶ()
    {
        await using var idp = await FakeIdp.StartAsync();
        using (var factory = OidcFactory(idp, withApiKey: true))
        using (var browser = factory.Browser())
        {
            var page = await PageAsync(browser, AuthorizationUrl());
            Assert.Contains("name=\"apiKey\"", page);
            Assert.Matches("action=\"/account/oidc\"", page);
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/pleasanter")).StatusCode);
        }

        using var only = OidcFactory(idp);
        using var onlyBrowser = only.Browser();
        using var redirect = await onlyBrowser.GetAsync(AuthorizationUrl());
        Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
        Assert.StartsWith("/account/oidc?culture=", redirect.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task OIDCを有効にしなければ開始も完了も存在しない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/oidc?requestTicket=x")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/oidc/complete?requestTicket=x&ticket=y")).StatusCode);
        // ハンドラーも登録されない（コールバックのパスは通常の 404）。
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/oidc/callback?code=x&state=y")).StatusCode);
    }

    [Fact]
    public async Task 未登録の利用者は拒否し利用者を作らない()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "nobody";
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var before = CountUsers(factory);
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains(OidcFailedMessage, result.Body);
        Assert.Equal(before, CountUsers(factory));
        Assert.DoesNotContain("nobody", string.Join("\n", logs.Messages));
        Assert.Contains("Users に一意に対応する行がない", string.Join("\n", logs.Messages));
    }

    private static long CountUsers(BridgeFactory factory)
    {
        using var connection = factory.UsersConnection();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM Users";
        return (long)command.ExecuteScalar()!;
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2020-01-01 00:00:00")]
    [InlineData("UserSettings", "{\"DisableApi\":true}")]
    public async Task 無効ロック期限切れAPI禁止の利用者は同じ失敗として拒否する(string column, string value)
    {
        await using var idp = await FakeIdp.StartAsync();
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, logs: logs);
        factory.ChangeUser(column, value);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains(OidcFailedMessage, result.Body);
        Assert.DoesNotContain("original-key", result.Body);
    }

    [Fact]
    public async Task APIキー未発行の利用者には発行の案内を出す()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "bob";
        using var factory = OidcFactory(idp);
        factory.ChangeUser("ApiKey", "", 3);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains("API キーが未発行です", result.Body);
    }

    [Fact]
    public async Task 許可拒否リストの拒否は同意の前で止める()
    {
        await using var idp = await FakeIdp.StartAsync();
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, o => o.ConnectionAccess.Deny.UserIds = [1], logs);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent);
        Assert.Contains(DeniedMessage, result.Body);
        Assert.Contains("許可・拒否リストにより接続を拒否しました（地点 consent、モード Oidc", string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task 許可リストに入っていない利用者は拒否し入っている利用者は通る()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp, o => o.ConnectionAccess.Allow.UserIds = [3]);
        using var browser = factory.Browser();
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        idp.Subject = "bob";
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
    }

    [Fact]
    public async Task 同意のあとに無効化された利用者へは認可コードを出さない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent);
        factory.ChangeUser("Disabled", "1");
        var approval = await PostAsync(browser, AuthorizationUrl(), result.Body, new() { ["decision"] = "approve", ["ticket"] = Hidden(result.Body, "ticket") });
        var final = await browser.GetAsync(approval.Headers.Location);
        Assert.DoesNotContain("code=", final.Headers.Location?.Query ?? "");
    }

    [Fact]
    public async Task 照合の既定は大文字小文字を区別し指定すると区別せず曖昧なら拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        factory.Sql("INSERT INTO Users VALUES (1, 10, 'ALICE', 'x', 'upper-key', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var browser = factory.Browser();
        // 既定: 大文字小文字を区別する。alice は 1 行だけに一致。
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        // 大文字小文字だけ違う値は一致しない。
        idp.Subject = "Alice";
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);

        using var insensitive = OidcFactory(idp, o => o.Oidc.Match.CaseInsensitive = true);
        insensitive.Sql("INSERT INTO Users VALUES (1, 10, 'ALICE', 'x', 'upper-key', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var insensitiveBrowser = insensitive.Browser();
        // 区別しない指定でも、大文字小文字だけ違う行が複数あれば曖昧として拒否する。
        idp.Subject = "alice";
        Assert.False((await OidcRunAsync(insensitiveBrowser, AuthorizationUrl())).ReachedConsent);
        insensitive.Sql("DELETE FROM Users WHERE UserId = 10;");
        idp.Subject = "ALICE";
        Assert.True((await OidcRunAsync(insensitiveBrowser, AuthorizationUrl())).ReachedConsent);
    }

    [Fact]
    public async Task ScimExternalIdで照合でき既定のLoginIdでは一致しない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp, o => o.Oidc.Match.Column = IdpMatchOptions.ScimExternalIdColumn);
        factory.Sql("ALTER TABLE Users ADD COLUMN ScimExternalId TEXT; UPDATE Users SET ScimExternalId = 'ext-0001' WHERE UserId = 1;");
        using var browser = factory.Browser();
        idp.Subject = "alice";
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        idp.Subject = "ext-0001";
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent, result.Body);
        Assert.Contains("alice", result.Body);
    }

    [Fact]
    public async Task メールで照合するときはメールの確認済みを要求しドメインの切り落としは指定したときだけ()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "any-subject";
        idp.ExtraClaims["email"] = "alice@example.invalid";
        using var factory = OidcFactory(idp, o =>
        {
            o.Oidc.MatchClaim = "email";
            o.Oidc.Scopes = ["email"];
            o.Oidc.Match.StripEmailDomain = true;
        });
        using var browser = factory.Browser();
        // email_verified がない・false は拒否。
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        idp.ExtraClaims["email_verified"] = false;
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        idp.ExtraClaims["email_verified"] = true;
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        // メール形式でない値は拒否。
        idp.ExtraClaims["email"] = "alice";
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);

        // 切り落としなしでは、メール全体が LoginId と一致しないので拒否。
        using var strict = OidcFactory(idp, o => { o.Oidc.MatchClaim = "email"; o.Oidc.Scopes = ["email"]; });
        using var strictBrowser = strict.Browser();
        idp.ExtraClaims["email"] = "alice@example.invalid";
        Assert.False((await OidcRunAsync(strictBrowser, AuthorizationUrl())).ReachedConsent);
    }

    [Fact]
    public async Task 対応付けのクレームが複数の値や配列なら拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["login"] = new[] { "alice", "bob" };
        using var factory = OidcFactory(idp, o => o.Oidc.MatchClaim = "login");
        using var browser = factory.Browser();
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        idp.ExtraClaims["login"] = "alice";
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        // クレームが存在しない場合も拒否。
        using var missing = OidcFactory(idp, o => o.Oidc.MatchClaim = "nothing");
        using var missingBrowser = missing.Browser();
        Assert.False((await OidcRunAsync(missingBrowser, AuthorizationUrl())).ReachedConsent);
    }

    public static IEnumerable<object[]> BadIdTokens()
    {
        yield return ["署名不正", new Action<FakeIdp>(i => i.SignWithUnpublishedKey = true)];
        yield return ["期限切れ", new Action<FakeIdp>(i => i.ExpiresInSeconds = -3600)];
        yield return ["発行者の不一致", new Action<FakeIdp>(i => i.IssuerOverride = "https://evil.example/")];
        yield return ["aud の不一致", new Action<FakeIdp>(i => i.AudienceOverride = "another-client")];
        yield return ["nonce の不一致", new Action<FakeIdp>(i => i.NonceOverride = "forged-nonce")];
        yield return ["aud が複数で azp がない", new Action<FakeIdp>(i => i.AudiencesOverride = [FakeIdp.ClientId, "other"])];
    }

    [Theory]
    [MemberData(nameof(BadIdTokens))]
    public async Task 不正なIDトークンは拒否する(string name, Action<FakeIdp> break_)
    {
        await using var idp = await FakeIdp.StartAsync();
        var logs = new CapturingLogs();
        break_(idp);
        using var factory = OidcFactory(idp, logs: logs);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.False(result.ReachedConsent, name + result.Body);
        Assert.Single(idp.TokenRequests);
        Assert.DoesNotContain("original-key", result.Body);
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("OIDC のログインに失敗しました", logText);
        // 「eyJ」だけの部分一致は、乱数の base64url（state・nonce）に偶然当たって不安定になる。JWT の形（ヘッダー.本文.署名）で調べる。
        Assert.DoesNotMatch(new System.Text.RegularExpressions.Regex(@"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), logText);
    }

    [Fact]
    public async Task audが複数でもazpが自分なら通る()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.AudiencesOverride = [FakeIdp.ClientId, "other"];
        idp.ExtraClaims["azp"] = FakeIdp.ClientId;
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
    }

    [Fact]
    public async Task stateが違うコールバックとIdP起点の応答は交換せず拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        var tampered = await OidcRunAsync(browser, AuthorizationUrl(), tamper: uri => new Uri(Regex.Replace(uri.ToString(), "state=[^&]+", "state=forged")));
        Assert.False(tampered.ReachedConsent);
        Assert.Empty(idp.TokenRequests);

        // IdP 起点（開始していないブラウザーへ、IdP が応答だけを送る）: 相関の Cookie も state もない。
        using var other = factory.Browser();
        using var unsolicited = await other.GetAsync("/account/oidc/callback?code=abc&state=forged&iss=" + Uri.EscapeDataString(idp.Authority));
        Assert.NotEqual(HttpStatusCode.OK, unsolicited.StatusCode);
        Assert.Empty(idp.TokenRequests);
        var body = await unsolicited.Content.ReadAsStringAsync();
        Assert.DoesNotContain("name=\"ticket\"", body);
    }

    [Fact]
    public async Task 同じコールバックの再送と別のブラウザーでの再生は拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        var first = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(first.ReachedConsent);
        // 同じブラウザーで再送: 相関の Cookie は使用済み。
        var replay = await browser.GetAsync(first.Callback);
        var replayBody = replay.StatusCode == HttpStatusCode.Redirect
            ? await (await browser.GetAsync(replay.Headers.Location)).Content.ReadAsStringAsync()
            : await replay.Content.ReadAsStringAsync();
        Assert.DoesNotContain("name=\"ticket\"", replayBody);
        Assert.Single(idp.TokenRequests);

        // 開始したブラウザーとは別のブラウザー（Cookie なし）へ、盗んだコールバックを送る。
        var steal = await OidcRunAsync(browser, AuthorizationUrl(), followComplete: false);
        using var thief = factory.Browser();
        using var stolen = await thief.GetAsync(steal.Callback);
        Assert.DoesNotContain("ticket=", stolen.Headers.Location?.ToString() ?? "");
    }

    [Fact]
    public async Task 完了の票は使い捨てで再利用できず他の要求の票とも交換できない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        using var first = await browser.GetAsync(AuthorizationUrl());
        var start = await browser.GetAsync(first.Headers.Location);
        using var idpHttp = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        using var fromIdp = await idpHttp.GetAsync(start.Headers.Location);
        var toComplete = await browser.GetAsync(fromIdp.Headers.Location);
        var completeUrl = toComplete.Headers.Location!;
        var one = await browser.GetAsync(completeUrl);
        Assert.Contains("name=\"ticket\"", await one.Content.ReadAsStringAsync());
        var two = await browser.GetAsync(completeUrl);
        Assert.DoesNotContain("name=\"ticket\"", await two.Content.ReadAsStringAsync());
        // 偽の票・欠けた票。
        var forged = Regex.Replace(completeUrl.ToString(), "ticket=[^&]+", "ticket=forged");
        var forgedResponse = await browser.GetAsync(forged);
        Assert.DoesNotContain("name=\"ticket\"", await forgedResponse.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync("/account/oidc/complete?ticket=forged")).StatusCode);
    }

    [Fact]
    public async Task 署名鍵のローテーションでは新しい鍵を取り直し短い間隔での連続した取り直しは抑える()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        Assert.Equal(1, idp.JwksRequests);
        // IdP が新しい鍵 k2 で署名する。未知の鍵 ID を見て 1 回だけ取り直す。
        idp.AddKey("k2");
        idp.PublishedKids.Add("k2");
        idp.SigningKid = "k2";
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        Assert.Equal(2, idp.JwksRequests);
        // さらに未知の鍵 k3（公開済み）で署名しても、最小の間隔の間は取り直さず拒否する（偽の鍵 ID による連打を防ぐ）。
        idp.AddKey("k3");
        idp.PublishedKids.Add("k3");
        idp.SigningKid = "k3";
        Assert.False((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        Assert.Equal(2, idp.JwksRequests);
    }

    [Fact]
    public async Task IdPの設定の誤りは起動時に拒否する()
    {
        await using var idp = await FakeIdp.StartAsync();
        void Boom(Action<BridgeOptions> configure)
        {
            using var factory = OidcFactory(idp, configure);
            var ex = Assert.ThrowsAny<Exception>(() => factory.Browser());
            Assert.Contains("Oidc", ex.ToString());
        }

        Boom(o => o.Oidc.Authority = "");
        Boom(o => o.Oidc.Authority = "http://idp.example.com/");
        Boom(o => o.Oidc.Authority = "ftp://idp.example.com/");
        Boom(o => o.Oidc.ClientId = "");
        Boom(o => o.Oidc.MatchClaim = "bad claim");
        Boom(o => o.Oidc.Match.Column = "Password");
        Boom(o => o.Oidc.TimeoutSeconds = 0);
        Boom(o => o.Oidc.Scopes = ["bad scope"]);
    }

    [Fact]
    public void 綴りの違う設定の項目は黙って無視せず起動を拒否する()
    {
        static Microsoft.Extensions.Configuration.IConfiguration Config(params (string Key, string Value)[] items)
            => new Microsoft.Extensions.Configuration.ConfigurationBuilder()
                .AddInMemoryCollection(items.Select(x => new KeyValuePair<string, string?>(x.Key, x.Value))).Build();
        var ex = Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:Authority", "https://idp.example/"), ("Oidc:MatchClam", "sub"))));
        Assert.Contains("MatchClam", ex.Message);
        ex = Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(Config(("Oidc:Match:CaseInsensitive", "yes"), ("Oidc:TimeoutSeconds", "x"), ("Oidc:Scopes", "email"), ("Oidc:Match:Colum", "LoginId"))));
        Assert.Contains("CaseInsensitive", ex.Message);
        Assert.Contains("TimeoutSeconds", ex.Message);
        Assert.Contains("Scopes", ex.Message);
        Assert.Contains("Colum", ex.Message);
        OidcConfigCheck.Validate(Config(("Oidc:Authority", "https://idp.example/"), ("Oidc:Scopes:0", "email"), ("Oidc:Match:CaseInsensitive", "true")));
    }

    [Fact]
    public async Task ルート配置ではコールバックのURLとCookieのPathがルートになりIdPの登録どおりになる()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent);
        Assert.Equal("/account/oidc/callback", result.Callback!.AbsolutePath);
        var cookies = result.Start!.Headers.GetValues("Set-Cookie").ToList();
        Assert.Contains(cookies, c => c.StartsWith("McpBridge.Oidc.Corr") && c.Contains("path=/account/oidc/callback", StringComparison.OrdinalIgnoreCase)
            && c.Contains("samesite=lax", StringComparison.OrdinalIgnoreCase) && c.Contains("httponly", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task サブパスでもコールバックと完了と戻り先がサブパスの公開URLで組み立てられMCPまで通る(bool stripped)
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp, issuer: SubIssuer, subPath: true, services: s =>
        {
            if (stripped)
            {
                s.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter>(_ => new StripPrefixFilter());
            }
        });
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, SubAuthorizationUrl());
        Assert.True(result.ReachedConsent, result.Body);
        // IdP に登録する戻り先は、PathBase を含む公開 URL（Issuer + account/oidc/callback）。
        Assert.Equal("http://localhost/wrapper/account/oidc/callback", Assert.Single(idp.AuthorizeRequests)["redirect_uri"]);
        Assert.Equal("/wrapper/account/oidc/callback", result.Callback!.AbsolutePath);
        // 開始時の Cookie は、サブパス内のコールバックのパスに限定される。
        var cookies = result.Start!.Headers.GetValues("Set-Cookie").ToList();
        Assert.Contains(cookies, c => c.StartsWith("McpBridge.Oidc.Corr") && c.Contains("path=/wrapper/account/oidc/callback", StringComparison.OrdinalIgnoreCase));
        // 同意のフォーム・戻り先もサブパス付きで、MCP まで通る。
        await SubFinishAsync(factory, browser, result.Body, stripped);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
    }

    [Fact]
    public async Task IdP起点のログアウト通知の受け口は使わない()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp);
        using var browser = factory.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/account/oidc/remote-signout?iss=x&sid=y")).StatusCode);
    }

    [Fact]
    public async Task IdPに接続できないときは利用者に分かる案内を出し理由は内部ログにだけ残す()
    {
        var idp = await FakeIdp.StartAsync();
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, logs: logs);
        using var browser = factory.Browser();
        using var first = await browser.GetAsync(AuthorizationUrl());
        var authority = idp.Authority;
        await idp.DisposeAsync();
        using var start = await browser.GetAsync(first.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        var body = WebUtility.HtmlDecode(await start.Content.ReadAsStringAsync());
        Assert.Contains("ログインサービスに接続できません", body);
        Assert.DoesNotContain(authority, body);
        Assert.Contains("IdP のメタデータを取得できません", string.Join(Environment.NewLine, logs.Messages));
    }

    [Fact]
    public async Task メタデータの取得はリダイレクトに従わない()
    {
        // 探索の取得がリダイレクトされる IdP は、別の接続先へ誘導できてしまうため、ログインを拒否する。
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp, o => o.Oidc.Authority = idp.Authority + "/redirect-me");
        using var browser = factory.Browser();
        using var first = await browser.GetAsync(AuthorizationUrl());
        var start = await browser.GetAsync(first.Headers.Location);
        Assert.NotEqual(HttpStatusCode.Redirect, start.StatusCode);
        Assert.Equal(0, idp.DiscoveryRequests);
    }

    // ---- 認証の新しさ（RequireRecentAuthentication。#345） ----

    private static void Recent(BridgeOptions o)
    {
        o.Oidc.ForceReauthentication = true;
        o.Oidc.RequireRecentAuthentication = true;
    }

    private static long UnixNow(int offsetSeconds = 0) => DateTimeOffset.UtcNow.AddSeconds(offsetSeconds).ToUnixTimeSeconds();

    [Fact]
    public async Task 既定ではmax_ageを付けず古いauth_timeでも通る()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.ExtraClaims["auth_time"] = UnixNow(-3 * 3600);
        using var factory = OidcFactory(idp, o => o.Oidc.ForceReauthentication = true);
        using var browser = factory.Browser();
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        var authorize = Assert.Single(idp.AuthorizeRequests);
        Assert.Equal("login", authorize["prompt"]);
        Assert.DoesNotContain("max_age", authorize.Keys);
    }

    [Fact]
    public async Task 有効にするとmax_ageを付け新しいauth_timeは数値でも文字列でも通る()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp, Recent);
        using var browser = factory.Browser();
        idp.ExtraClaims["auth_time"] = UnixNow();
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        idp.ExtraClaims["auth_time"] = UnixNow().ToString();
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        // 時計のずれの範囲内（許容は 60 秒）は通る。
        idp.ExtraClaims["auth_time"] = UnixNow(-30);
        Assert.True((await OidcRunAsync(browser, AuthorizationUrl())).ReachedConsent);
        Assert.All(idp.AuthorizeRequests, r =>
        {
            Assert.Equal("0", r["max_age"]);
            Assert.Equal("login", r["prompt"]);
        });
    }

    [Fact]
    public async Task 有効にすると古い値と欠落と解釈できない値と未来は拒否しログに分類だけを残す()
    {
        await using var idp = await FakeIdp.StartAsync();
        var logs = new CapturingLogs();
        using var factory = OidcFactory(idp, Recent, logs: logs);
        using var browser = factory.Browser();
        var cases = new (string Name, object? Value, string Category)[]
        {
            ("古い", UnixNow(-3 * 3600), "oidc_auth_time_stale"),
            ("許容の外", UnixNow(-90), "oidc_auth_time_stale"),
            ("欠落", null, "oidc_auth_time_missing"),
            ("解釈できない", "yesterday", "oidc_auth_time_invalid"),
            ("未来", UnixNow(3600), "oidc_auth_time_future")
        };
        foreach (var (name, value, category) in cases)
        {
            idp.ExtraClaims.Remove("auth_time");
            if (value is not null)
            {
                idp.ExtraClaims["auth_time"] = value;
            }

            var result = await OidcRunAsync(browser, AuthorizationUrl());
            Assert.False(result.ReachedConsent, name);
            Assert.Contains(OidcFailedMessage, result.Body);
            Assert.Contains(category, string.Join("\n", logs.Messages));
        }

        Assert.DoesNotContain("yesterday", string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task OIDCの追加のIdPでも認証の新しさを検証する()
    {
        await using var idp = await FakeIdp.StartAsync();
        var entry = OidcEntry(idp, "alpha", "Alpha", "a-");
        entry.Oidc!.ForceReauthentication = entry.Oidc.RequireRecentAuthentication = true;
        var logs = new CapturingLogs();
        using var factory = MultiFactory([entry], logs: logs);
        factory.ChangeUser("LoginId", "a-alice", 1);
        using var browser = factory.Browser();
        async Task<string> RunAsync() => (await OidcRunAsync(browser, AuthorizationUrl())).Body;

        idp.ExtraClaims["auth_time"] = UnixNow();
        Assert.Contains("name=\"ticket\"", await RunAsync());
        idp.ExtraClaims["auth_time"] = UnixNow(-3 * 3600);
        Assert.DoesNotContain("name=\"ticket\"", await RunAsync());
        Assert.Contains("oidc_auth_time_stale", string.Join("\n", logs.Messages));
        Assert.All(idp.AuthorizeRequests, r => Assert.Equal("0", r["max_age"]));
    }

    [Fact]
    public void 認証の新しさの規則は基準時刻がなければ拒否し重複も拒否する()
    {
        var now = DateTimeOffset.UtcNow;
        var skew = TimeSpan.FromSeconds(60);
        var issued = now.ToUnixTimeMilliseconds().ToString();
        string Seconds(DateTimeOffset t) => t.ToUnixTimeSeconds().ToString();
        Assert.Null(OidcAuthTimeRules.Check([Seconds(now)], issued, skew, now));
        Assert.Null(OidcAuthTimeRules.Check([Seconds(now) + ".5"], issued, skew, now));
        Assert.Equal("oidc_auth_time_no_baseline", OidcAuthTimeRules.Check([Seconds(now)], null, skew, now));
        Assert.Equal("oidc_auth_time_no_baseline", OidcAuthTimeRules.Check([Seconds(now)], "abc", skew, now));
        Assert.Equal("oidc_auth_time_ambiguous", OidcAuthTimeRules.Check([Seconds(now), Seconds(now)], issued, skew, now));
        Assert.Equal("oidc_auth_time_invalid", OidcAuthTimeRules.Check(["NaN"], issued, skew, now));
        Assert.Equal("oidc_auth_time_invalid", OidcAuthTimeRules.Check(["1e30"], issued, skew, now));
        // 境界。要求の発行から許容幅を引いた時刻ちょうどは拒否し、1 秒後は通る。
        var wholeSecond = (now.ToUnixTimeSeconds() * 1000).ToString();
        Assert.Equal("oidc_auth_time_stale", OidcAuthTimeRules.Check([Seconds(now - skew)], wholeSecond, skew, now));
        Assert.Null(OidcAuthTimeRules.Check([Seconds(now - skew + TimeSpan.FromSeconds(1))], wholeSecond, skew, now));
    }

    [Fact]
    public async Task OIDCの認証の新しさはForceReauthenticationなしでは起動できず設定の型も検査する()
    {
        await using var idp = await FakeIdp.StartAsync();
        using var factory = OidcFactory(idp, o => o.Oidc.RequireRecentAuthentication = true);
        Assert.Contains("ForceReauthentication", Assert.Throws<InvalidOperationException>(() => factory.CreateClient()).Message);
        var entry = OidcEntry(idp, "alpha", "Alpha");
        entry.Oidc!.RequireRecentAuthentication = true;
        Assert.Contains("ForceReauthentication", StartupError(() => MultiFactory([entry])));
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Oidc:RequireRecentAuthentication"] = "yes" }).Build();
        Assert.Throws<InvalidOperationException>(() => OidcConfigCheck.Validate(config));
    }
}
