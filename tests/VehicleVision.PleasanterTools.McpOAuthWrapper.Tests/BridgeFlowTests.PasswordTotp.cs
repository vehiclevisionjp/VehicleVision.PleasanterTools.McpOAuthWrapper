using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ID／パスワードモードの 2 段階目（Pleasanter 登録済みの TOTP。#239）の通しの試験。Pleasanter 本体と実際の DB では未確認（SQLite の Users の代用）。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory PasswordTotpFactory(Action<BridgeOptions>? configure = null, CapturingLogs? logs = null, string provider = "Local",
        FakeLdap? ldap = null, bool withColumn = true, bool registerAlice = true, bool enabled = true)
    {
        var factory = PasswordFactory(provider, ldap, o =>
        {
            o.PasswordLogin.Totp.Enabled = enabled;
            configure?.Invoke(o);
        }, logs);
        if (withColumn)
        {
            factory.Sql("ALTER TABLE Users ADD COLUMN SecretKey TEXT");
            if (registerAlice)
            {
                factory.Sql($"UPDATE Users SET SecretKey = '{TotpSecretBase32}', EnableSecretKey = 1 WHERE UserId = 1");
            }
        }

        return factory;
    }

    [Fact]
    public async Task 登録済みの利用者にはパスワードのあとにコードを求め通ると同意からトークンMCPまで進む()
    {
        var logs = new CapturingLogs();
        using var factory = PasswordTotpFactory(logs: logs);
        using var browser = factory.Browser();
        var totpPage = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"code\"", totpPage);
        Assert.Contains("autocomplete=\"one-time-code\"", totpPage);
        Assert.DoesNotContain("name=\"ticket\"", totpPage);
        Assert.DoesNotContain(GoodPassword, totpPage);
        Assert.DoesNotContain(PasswordLoginService.Hash(GoodPassword), totpPage);

        var code = CurrentTotp();
        var consent = await TotpPostAsync(browser, totpPage, code);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.DoesNotContain(code, consent);
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = await token.Content.ReadAsStringAsync();
        var access = System.Text.Json.JsonDocument.Parse(payload).RootElement.GetProperty("access_token").GetString()!;
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);

        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("TOTP を確認しました", logText);
        foreach (var secret in new[] { code, TotpSecretBase32, GoodPassword, PasswordLoginService.Hash(GoodPassword), "original-key" })
        {
            Assert.DoesNotContain(secret, logText);
            Assert.DoesNotContain(secret, payload);
        }
    }

    [Fact]
    public async Task 無効のときは従来どおりコードを求めず入力欄も経路も現れない()
    {
        using var factory = PasswordTotpFactory(enabled: false);
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        var consent = await PasswordPostAsync(browser, "alice", GoodPassword, page);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.DoesNotContain("name=\"code\"", consent);
        using var post = await browser.PostAsync("/account/totp", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "verify", ["code"] = CurrentTotp(), ["challenge"] = "x", ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
    }

    [Fact]
    public async Task APIキーモード側の設定はパスワードモードの流れを変えない()
    {
        using var factory = PasswordFactory(configure: o => o.LoginModes = ["ApiKey", "Password"]);
        using var plain = factory.Browser();
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(plain, "alice", GoodPassword));

        using var apiOnly = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["ApiKey", "Password"];
            o.Totp.Enabled = true;
        });
        using var browser = apiOnly.Browser();
        var consent = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.DoesNotContain("name=\"code\"", consent);
    }

    [Fact]
    public async Task 両方のモードで有効にすると各々がコードを求める()
    {
        using var factory = PasswordTotpFactory(o =>
        {
            o.LoginModes = ["ApiKey", "Password"];
            o.Totp.Enabled = true;
        });
        using var browser = factory.Browser();
        Assert.Contains("name=\"code\"", await PasswordPostAsync(browser, "alice", GoodPassword));
        using var other = factory.Browser();
        var page = await PageAsync(other, AuthorizationUrl());
        using var login = await other.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "login", ["apiKey"] = "original-key", ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        Assert.Contains("name=\"code\"", await login.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task 誤ったコードと再利用は同意へ進まず上限に達するとパスワードからやり直しになる()
    {
        using var factory = PasswordTotpFactory(o => o.Totp.MaxAttemptsPerUser = 3);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        var wrong = CurrentTotp() == "000000" ? "111111" : "000000";
        var failed = await TotpPostAsync(browser, page, wrong);
        Assert.DoesNotContain("name=\"ticket\"", failed);
        Assert.Contains("name=\"code\"", failed);
        Assert.Contains("role=\"alert\"", failed);

        // 通ったコードの再利用と、通った窓より前のコードは拒否する。
        var good = CurrentTotp();
        Assert.Contains("name=\"ticket\"", await TotpPostAsync(browser, page, good));
        using var second = factory.Browser();
        var secondPage = await PasswordPostAsync(second, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(second, secondPage, good));

        // 失敗は 3 回で上限。成功で戻したのは 1 回分だけで、パスワードをやり直しても計数は戻らない。
        using var third = factory.Browser();
        var thirdPage = await PasswordPostAsync(third, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(third, thirdPage, wrong));
        var limited = await TotpPostAsync(third, thirdPage, CurrentTotp(1));
        Assert.DoesNotContain("name=\"ticket\"", limited);
        Assert.DoesNotContain("name=\"code\"", limited);
        Assert.Contains("name=\"password\"", limited);

        using var fourth = factory.Browser();
        var fourthPage = await PasswordPostAsync(fourth, "alice", GoodPassword);
        var again = await TotpPostAsync(fourth, fourthPage, CurrentTotp(1));
        Assert.DoesNotContain("name=\"ticket\"", again);
    }

    [Fact]
    public async Task 許容幅の内のコードは通し外のコードは通さない()
    {
        using var factory = PasswordTotpFactory(o => o.Totp.DriftSteps = 1);
        using var near = factory.Browser();
        var nearPage = await PasswordPostAsync(near, "alice", GoodPassword);
        Assert.Contains("name=\"ticket\"", await TotpPostAsync(near, nearPage, CurrentTotp(1)));

        using var far = PasswordTotpFactory(o => o.Totp.DriftSteps = 1);
        using var browser = far.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(browser, page, CurrentTotp(3)));
    }

    [Fact]
    public async Task 誤ったパスワードではコードの画面へ進まない()
    {
        using var factory = PasswordTotpFactory();
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", "wrong-password");
        Assert.DoesNotContain("name=\"code\"", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Contains("name=\"password\"", page);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task 未登録の利用者は既定では拒否し許す設定のときだけ2段階目なしで通す(bool allow, bool disabledFlag)
    {
        var logs = new CapturingLogs();
        using var factory = PasswordTotpFactory(o => o.PasswordLogin.Totp.AllowUnregistered = allow, logs, registerAlice: disabledFlag);
        if (disabledFlag)
        {
            factory.Sql("UPDATE Users SET EnableSecretKey = 0 WHERE UserId = 1");
        }

        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"code\"", page);
        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        if (allow)
        {
            Assert.Contains("name=\"ticket\"", page);
            Assert.Contains("2 段階認証なしで進めます", logText);
            var approval = await PostAsync(browser, AuthorizationUrl(), page, new() { ["decision"] = "approve", ["ticket"] = Hidden(page, "ticket") });
            Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
            var finalStep = await browser.GetAsync(approval.Headers.Location);
            Assert.Contains("code=", finalStep.Headers.Location!.Query);
        }
        else
        {
            Assert.DoesNotContain("name=\"ticket\"", page);
            Assert.Contains("name=\"password\"", page);
            Assert.Contains("パスワードログインを拒否しました", logText);
        }
    }

    [Fact]
    public async Task 登録済みの利用者は未登録を許す設定でも必ずコードを求める()
    {
        using var factory = PasswordTotpFactory(o => o.PasswordLogin.Totp.AllowUnregistered = true);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"code\"", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Fact]
    public async Task 登録状況を読めないときは未登録を許す設定でも通さない()
    {
        var logs = new CapturingLogs();
        using var factory = PasswordTotpFactory(o => o.PasswordLogin.Totp.AllowUnregistered = true, logs, withColumn: false);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.DoesNotContain("name=\"code\"", page);
        Assert.Contains("TOTP の登録状況を読めません", string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task コードの票は同意の票として使えず2段階目を飛ばした同意にも進めない()
    {
        using var factory = PasswordTotpFactory();
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        var forged = await PostAsync(browser, AuthorizationUrl(), page, new() { ["decision"] = "approve", ["ticket"] = Hidden(page, "challenge") });
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);

        using var direct = await PostAsync(browser, AuthorizationUrl(), page, new() { ["decision"] = "verify", ["code"] = CurrentTotp(), ["challenge"] = "forged" });
        Assert.Equal(HttpStatusCode.BadRequest, direct.StatusCode);
    }

    [Theory]
    [InlineData("LDAP")]
    [InlineData("LDAP+Local")]
    public async Task LDAPの利用者にも本体と同じく2段階目を掛ける(string provider)
    {
        var ldap = new FakeLdap { Outcome = LdapOutcome.Authenticated };
        using var factory = PasswordTotpFactory(provider: provider, ldap: ldap);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", "any-ldap-password");
        Assert.Contains("name=\"code\"", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Contains("name=\"ticket\"", await TotpPostAsync(browser, page, CurrentTotp()));

        using var unregistered = PasswordTotpFactory(provider: provider, ldap: new FakeLdap { Outcome = LdapOutcome.Authenticated }, registerAlice: false);
        using var other = unregistered.Browser();
        var rejected = await PasswordPostAsync(other, "alice", "any-ldap-password");
        Assert.DoesNotContain("name=\"ticket\"", rejected);
        Assert.DoesNotContain("name=\"code\"", rejected);
    }

    [Fact]
    public async Task パスワードモードでもキャンセルはクライアントへ拒否を返す()
    {
        using var factory = PasswordTotpFactory();
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        using var response = await PostAsync(browser, AuthorizationUrl(), page, new() { ["decision"] = "deny", ["code"] = "", ["challenge"] = Hidden(page, "challenge") });
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("error=access_denied", response.Headers.Location!.Query);
    }

    [Fact]
    public void パスワードモードの2段階目の設定は起動時に検査する()
    {
        using var noMode = new BridgeFactory(configure: o => o.PasswordLogin.Totp.Enabled = true);
        Assert.Throws<InvalidOperationException>(() => noMode.Browser());
        using var allowOnly = PasswordFactory(configure: o => o.PasswordLogin.Totp.AllowUnregistered = true);
        Assert.Throws<InvalidOperationException>(() => allowOnly.Browser());
        // Totp:Required は、パスワードモードが残る構成を従来どおり拒否する。
        using var required = PasswordTotpFactory(o =>
        {
            o.LoginModes = ["ApiKey", "Password"];
            o.Totp.Enabled = true;
            o.Totp.Required = true;
        });
        Assert.Throws<InvalidOperationException>(() => required.Browser());
        using var drift = PasswordTotpFactory(o => o.Totp.DriftSteps = 9);
        Assert.Throws<InvalidOperationException>(() => drift.Browser());
        using var ok = PasswordTotpFactory(o => o.PasswordLogin.Totp.AllowUnregistered = true);
        ok.Browser();
    }

    [Fact]
    public void パスワードモードの2段階目の生の設定の綴り違いと型違いを起動時に拒否する()
    {
        static IConfiguration Config(params (string, string?)[] values)
            => new ConfigurationBuilder().AddInMemoryCollection(values.Select(x => new KeyValuePair<string, string?>(x.Item1, x.Item2))).Build();
        TotpConfigCheck.Validate(Config(("PasswordLogin:Totp:Enabled", "true"), ("PasswordLogin:Totp:AllowUnregistered", "false")));
        Assert.Throws<InvalidOperationException>(() => TotpConfigCheck.Validate(Config(("PasswordLogin:Totp:Enable", "true"))));
        Assert.Throws<InvalidOperationException>(() => TotpConfigCheck.Validate(Config(("PasswordLogin:Totp:AllowUnregistered", "yes"))));
    }

    [Fact]
    public async Task 検証部は登録状況を試行を数えずに返す()
    {
        using var factory = PasswordTotpFactory();
        _ = factory.Browser();
        var verifier = factory.Services.GetRequiredService<TotpVerifier>();
        for (var i = 0; i < 10; i++)
        {
            Assert.Equal(TotpRegistration.Registered, await verifier.CheckRegistrationAsync(1, 1, default));
        }

        Assert.Equal(TotpStatus.Verified, await verifier.VerifyAsync(1, 1, CurrentTotp(), default));
        Assert.Equal(TotpRegistration.NotRegistered, await verifier.CheckRegistrationAsync(1, 999, default));
    }
}
