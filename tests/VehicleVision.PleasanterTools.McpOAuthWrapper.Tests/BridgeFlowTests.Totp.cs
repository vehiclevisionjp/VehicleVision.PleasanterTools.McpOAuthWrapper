using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.Core.Security;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// API キーモードの 2 段階目（Pleasanter 登録済みの TOTP。#298）の通しの試験。Pleasanter 本体と実際の DB では未確認（SQLite の Users の代用）。
public sealed partial class BridgeFlowTests
{
    private const string TotpSecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    private static BridgeFactory TotpFactory(Action<BridgeOptions>? configure = null, CapturingLogs? logs = null, bool withColumn = true,
        bool registerAlice = true)
    {
        var factory = new BridgeFactory(configure: o =>
        {
            o.Totp.Enabled = true;
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                AddTraceLogs(s, logs);
            }
        });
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

    private static string CurrentTotp(int offset = 0)
        => TotpCode.Compute(TotpCode.DecodeSecret(TotpSecretBase32)!, TotpCode.TimeStepOf(DateTimeOffset.UtcNow) + offset);

    private static async Task<string> ApiKeyToTotpPageAsync(HttpClient browser, string apiKey = "original-key")
    {
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        using var response = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = apiKey });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    private static async Task<string> TotpPostAsync(HttpClient browser, string page, string code, string decision = "verify")
    {
        using var response = await PostAsync(browser, AuthorizationUrl(), page, new()
        {
            ["decision"] = decision, ["code"] = code, ["challenge"] = Hidden(page, "challenge")
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task APIキーの確認のあとにコードを求め通ると同意からトークンMCPまで進み秘密とコードをどこにも残さない()
    {
        var logs = new CapturingLogs();
        using var factory = TotpFactory(logs: logs);
        using var browser = factory.Browser();
        var totpPage = await ApiKeyToTotpPageAsync(browser);
        Assert.Contains("name=\"code\"", totpPage);
        Assert.Contains("autocomplete=\"one-time-code\"", totpPage);
        Assert.Contains("inputmode=\"numeric\"", totpPage);
        Assert.DoesNotContain("name=\"ticket\"", totpPage);
        Assert.DoesNotContain("original-key", totpPage);

        var code = CurrentTotp();
        var consent = await TotpPostAsync(browser, totpPage, code);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.DoesNotContain(code, consent);
        Assert.DoesNotContain(TotpSecretBase32, consent);
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = await token.Content.ReadAsStringAsync();
        Assert.DoesNotContain(code, payload);
        Assert.DoesNotContain(TotpSecretBase32, payload);
        var access = System.Text.Json.JsonDocument.Parse(payload).RootElement.GetProperty("access_token").GetString()!;
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);

        AssertFrameworkDetailCollected(logs);
        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("TOTP を確認しました", logText);
        Assert.DoesNotContain(code, logText);
        Assert.DoesNotContain(TotpSecretBase32, logText);
        Assert.DoesNotContain("original-key", logText);
        var stateDirectory = Path.Combine(factory.Root, "state");
        foreach (var file in Directory.Exists(stateDirectory) ? Directory.GetFiles(stateDirectory, "*", SearchOption.AllDirectories) : [])
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            var content = Encoding.UTF8.GetString(bytes);
            Assert.DoesNotContain(TotpSecretBase32, content);
            Assert.DoesNotContain("original-key", content);
        }
    }

    [Fact]
    public async Task 間違ったコードでは同意へ進まず誤ったAPIキーではコードの画面へ進まない()
    {
        using var factory = TotpFactory();
        using var browser = factory.Browser();
        var totpPage = await ApiKeyToTotpPageAsync(browser);
        var wrong = await TotpPostAsync(browser, totpPage, CurrentTotp() == "000000" ? "111111" : "000000");
        Assert.DoesNotContain("name=\"ticket\"", wrong);
        Assert.Contains("name=\"code\"", wrong);
        Assert.Contains("role=\"alert\"", wrong);

        using var other = factory.Browser();
        var bad = await ApiKeyToTotpPageAsync(other, "wrong-key");
        Assert.DoesNotContain("name=\"code\"", bad);
        Assert.Contains("name=\"apiKey\"", bad);
    }

    [Fact]
    public async Task 使用済みのコードは再利用できない()
    {
        using var factory = TotpFactory();
        var code = CurrentTotp();
        using (var first = factory.Browser())
        {
            var page = await ApiKeyToTotpPageAsync(first);
            Assert.Contains("name=\"ticket\"", await TotpPostAsync(first, page, code));
        }

        using var second = factory.Browser();
        var secondPage = await ApiKeyToTotpPageAsync(second);
        var replayed = await TotpPostAsync(second, secondPage, code);
        Assert.DoesNotContain("name=\"ticket\"", replayed);
        // 通った窓より前の窓のコード（許容幅の内）も通さない。
        var older = await TotpPostAsync(second, secondPage, CurrentTotp(-1));
        Assert.DoesNotContain("name=\"ticket\"", older);
    }

    [Fact]
    public async Task 試行の上限に達すると正しいコードも通さずAPIキーのログインからやり直しになる()
    {
        using var factory = TotpFactory(o => o.Totp.MaxAttemptsPerUser = 2);
        using var browser = factory.Browser();
        var page = await ApiKeyToTotpPageAsync(browser);
        var wrong = CurrentTotp() == "000000" ? "111111" : "000000";
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(browser, page, wrong));
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(browser, page, wrong));
        var limited = await TotpPostAsync(browser, page, CurrentTotp());
        Assert.DoesNotContain("name=\"ticket\"", limited);
        Assert.DoesNotContain("name=\"code\"", limited);
        Assert.Contains("name=\"apiKey\"", limited);
    }

    [Fact]
    public async Task クライアントIPごとの上限でも拒否する()
    {
        using var factory = TotpFactory(o => { o.Totp.MaxAttemptsPerIp = 1; o.Totp.MaxAttemptsPerUser = 50; });
        using var browser = factory.Browser();
        var page = await ApiKeyToTotpPageAsync(browser);
        var wrong = CurrentTotp() == "000000" ? "111111" : "000000";
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(browser, page, wrong));
        Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(browser, page, CurrentTotp()));
    }

    // 利用者の上限で拒否した分まで接続元の回数に残すと、同じ接続元のほかの利用者が締め出される（#435）。
    [Fact]
    public async Task 利用者の上限で拒否した試行は接続元の回数に残さない()
    {
        using var factory = TotpFactory(o => { o.Totp.MaxAttemptsPerUser = 1; o.Totp.MaxAttemptsPerIp = 2; });
        factory.Sql($"UPDATE Users SET SecretKey = '{TotpSecretBase32}', EnableSecretKey = 1 WHERE UserId = 3");
        using var alice = factory.Browser();
        var alicePage = await ApiKeyToTotpPageAsync(alice);
        await TotpPostAsync(alice, alicePage, CurrentTotp() == "000000" ? "111111" : "000000");
        for (var i = 0; i < 2; i++)
        {
            Assert.DoesNotContain("name=\"ticket\"", await TotpPostAsync(alice, alicePage, CurrentTotp()));
        }

        using var bob = factory.Browser();
        var bobPage = await ApiKeyToTotpPageAsync(bob, "bob-key");
        Assert.Contains("name=\"ticket\"", await TotpPostAsync(bob, bobPage, CurrentTotp()));
    }

    [Theory]
    [InlineData("unregistered")]
    [InlineData("disabled")]
    [InlineData("no-column")]
    public async Task 未登録と無効と列なしの利用者は正しい形のコードでも通さない(string kind)
    {
        var logs = new CapturingLogs();
        using var factory = TotpFactory(logs: logs, withColumn: kind != "no-column", registerAlice: kind == "disabled");
        if (kind == "disabled")
        {
            factory.Sql("UPDATE Users SET EnableSecretKey = 0 WHERE UserId = 1");
        }

        using var browser = factory.Browser();
        var page = await ApiKeyToTotpPageAsync(browser);
        var result = await TotpPostAsync(browser, page, CurrentTotp());
        Assert.DoesNotContain("name=\"ticket\"", result);
        if (kind == "no-column")
        {
            Assert.Contains("TOTP の秘密を読めません", string.Join("\n", logs.Messages));
        }

        Assert.DoesNotContain(CurrentTotp(), string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task キャンセルはクライアントへ拒否を返す()
    {
        using var factory = TotpFactory();
        using var browser = factory.Browser();
        var page = await ApiKeyToTotpPageAsync(browser);
        using var response = await PostAsync(browser, AuthorizationUrl(), page, new() { ["decision"] = "deny", ["code"] = "", ["challenge"] = Hidden(page, "challenge") });
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("error=access_denied", response.Headers.Location!.Query);
    }

    [Fact]
    public async Task 既定の無効では画面にもコードの入力にも経路にも現れない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        using var login = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        var consent = await login.Content.ReadAsStringAsync();
        Assert.Contains("name=\"ticket\"", consent);
        Assert.DoesNotContain("name=\"code\"", consent);
        using var post = await browser.PostAsync("/account/totp", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "verify", ["code"] = "123456", ["challenge"] = "x", ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
    }

    [Fact]
    public async Task 有効にしたときのコードの経路はAPIキーのログインを経ずに直接は使えない()
    {
        using var factory = TotpFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        using var post = await browser.PostAsync("/account/totp", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "verify", ["code"] = CurrentTotp(), ["challenge"] = "forged", ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        Assert.Equal(HttpStatusCode.BadRequest, post.StatusCode);
    }

    [Fact]
    public async Task 使用済みの時間窓は大きい番号のときだけ進む()
    {
        using var factory = TotpFactory();
        var state = factory.Services.GetRequiredService<IBridgeState>();
        Assert.True(await state.TryAdvanceAsync("totp-step:1:9", 100, DateTimeOffset.UtcNow.AddMinutes(2)));
        Assert.False(await state.TryAdvanceAsync("totp-step:1:9", 100, DateTimeOffset.UtcNow.AddMinutes(2)));
        Assert.False(await state.TryAdvanceAsync("totp-step:1:9", 99, DateTimeOffset.UtcNow.AddMinutes(2)));
        Assert.True(await state.TryAdvanceAsync("totp-step:1:9", 101, DateTimeOffset.UtcNow.AddMinutes(2)));
        Assert.True(await state.TryAdvanceAsync("totp-step:1:10", 50, DateTimeOffset.UtcNow.AddMinutes(2)));
    }

    [Fact]
    public void 必須にしたときに2段階目を通らない経路が残る構成は起動時に拒否する()
    {
        using (var ok = new BridgeFactory(configure: o => { o.Totp.Enabled = true; o.Totp.Required = true; }))
        {
            ok.Browser();
        }

        foreach (var modes in new[] { new[] { "ApiKey", "Password" }, ["ApiKey", "PleasanterSession"], ["Password"], ["ApiKey", "Oidc"], ["ApiKey", "Windows"] })
        {
            using var bad = new BridgeFactory(configure: o =>
            {
                o.LoginModes = [.. modes];
                o.Totp.Enabled = true;
                o.Totp.Required = true;
            });
            Assert.Throws<InvalidOperationException>(() => bad.Browser());
        }

        // 必須でない有効化は、ほかのモードとの併用を許す（2 段階目は API キーモードだけに掛かる）。
        using var mixed = new BridgeFactory(configure: o => { o.LoginModes = ["ApiKey", "Password"]; o.Totp.Enabled = true; });
        mixed.Browser();
    }

    [Fact]
    public void 有効にしたのにAPIキーモードがない構成と範囲外の設定は起動時に拒否する()
    {
        using var noApiKey = new BridgeFactory(configure: o => { o.LoginModes = ["Password"]; o.Totp.Enabled = true; });
        Assert.Throws<InvalidOperationException>(() => noApiKey.Browser());
        using var requiredOnly = new BridgeFactory(configure: o => o.Totp.Required = true);
        Assert.Throws<InvalidOperationException>(() => requiredOnly.Browser());
        using var drift = new BridgeFactory(configure: o => { o.Totp.Enabled = true; o.Totp.DriftSteps = 9; });
        Assert.Throws<InvalidOperationException>(() => drift.Browser());
    }

    [Fact]
    public void 読み取り接続は未設定なら通常の接続になりTotpConnectionStringがあればそれを使う()
    {
        var plain = new PleasanterConnectionFactory(new RdsOptions { Dbms = "PostgreSQL", UserConnectionString = "Host=a;Database=x" });
        using var normal = plain.CreateTotpReader();
        Assert.Contains("Host=a", normal.ConnectionString);
        var split = new PleasanterConnectionFactory(new RdsOptions
        {
            Dbms = "PostgreSQL", UserConnectionString = "Host=a;Database=x", TotpConnectionString = "Host=b;Database=x"
        });
        using var separate = split.CreateTotpReader();
        Assert.Contains("Host=b", separate.ConnectionString);
        using var others = split.Create();
        Assert.Contains("Host=a", others.ConnectionString);
    }
}
