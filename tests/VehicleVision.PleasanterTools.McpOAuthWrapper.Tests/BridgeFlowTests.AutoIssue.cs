using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）の通しの試験。
// 書き込みは本番と同じ条件付き UPDATE を SQLite の Users へ行う差し替えのストアで代用し、実際の DBMS では _development/tests で確かめる。
public sealed partial class BridgeFlowTests
{
    // 試験専用の値（秘密ではない）。環境変数は Enabled のときだけ読まれるため、ほかの試験に影響しない。
    private const string AutoIssueSecretHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    private const string AutoIssueEvidence = "App_Data/Wrapper/apikey-auto-issue.jsonl";
    private const string MissingKeyText = "API キーが未発行です";

    private static BridgeFactory AutoIssueFactory(SqliteKeyStore store, Action<BridgeOptions>? configure = null, CapturingLogs? logs = null,
        Action<IServiceCollection>? services = null, bool enabled = true)
    {
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.ConnectionStringVariable, "Host=test-only;Username=wrapper_writer");
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.HmacSecretVariable, AutoIssueSecretHex);
        var factory = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["Password"];
            o.AutoIssueApiKey.Enabled = enabled;
            o.AutoIssueApiKey.EvidenceLogPath = AutoIssueEvidence;
            configure?.Invoke(o);
        }, configureServices: s =>
        {
            s.RemoveAll<IApiKeyStore>();
            s.AddSingleton<IApiKeyStore>(store);
            if (logs is not null)
            {
                s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
            }

            services?.Invoke(s);
        });
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "");
        return factory;
    }

    private static string EvidencePath(BridgeFactory factory) => Path.Combine(factory.Root, "App_Data", "Wrapper", "apikey-auto-issue.jsonl");

    private static List<JsonElement> EvidenceLines(BridgeFactory factory)
    {
        var path = EvidencePath(factory);
        if (!File.Exists(path))
        {
            return [];
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonDocument.Parse(line).RootElement.Clone()).ToList();
    }

    private static string EvidenceText(BridgeFactory factory)
    {
        var path = EvidencePath(factory);
        if (!File.Exists(path))
        {
            return "";
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static async Task<(string Payload, string Access)> ApproveToTokenAsync(HttpClient browser, string consent)
    {
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = await token.Content.ReadAsStringAsync();
        return (payload, JsonDocument.Parse(payload).RootElement.GetProperty("access_token").GetString()!);
    }

    [Fact]
    public async Task 自動発行はパスワードのログインでキーのない本人に発行し新しいキーでMCPへ中継しキーをどこにも残さない()
    {
        var logs = new CapturingLogs();
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store, logs: logs);
        using var browser = factory.Browser();
        var consent = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"ticket\"", consent);
        var key = factory.ReadApiKey(1);
        Assert.Matches("^[0-9a-f]{128}$", key);
        Assert.Equal(1, store.Updated);

        var (payload, access) = await ApproveToTokenAsync(browser, consent);
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal([key], factory.Upstream.Keys);

        // 証左: attempt を先に書き、issued にはフィンガープリントだけを残す。
        var lines = EvidenceLines(factory);
        Assert.Equal(["attempt", "issued"], lines.Select(line => line.GetProperty("event").GetString()));
        Assert.All(lines, line =>
        {
            Assert.Equal(AuditLog.LoginAutoIssueMethod, line.GetProperty("method").GetString());
            Assert.Equal("login_password", line.GetProperty("route").GetString());
            Assert.Equal(1, line.GetProperty("tenantId").GetInt32());
            Assert.Equal(1, line.GetProperty("userId").GetInt32());
        });
        Assert.Equal(KeyFingerprint.Compute(KeyFingerprint.ParseSecret(AutoIssueSecretHex)!, key),
            lines[1].GetProperty("keyFingerprint").GetString());

        var logText = string.Join("\n", logs.Messages);
        Assert.Contains("API キーの自動発行", logText);
        foreach (var text in new[] { consent, payload, logText, EvidenceText(factory) })
        {
            Assert.DoesNotContain(key, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(AutoIssueSecretHex, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("wrapper_writer", text);
            Assert.DoesNotContain(GoodPassword, text);
        }
    }

    [Fact]
    public async Task 自動発行はキーがある利用者には発行せず既存のキーを使う()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store);
        factory.ChangeUser("ApiKey", "original-key");
        using var browser = factory.Browser();
        var consent = await PasswordPostAsync(browser, "alice", GoodPassword);
        var (_, access) = await ApproveToTokenAsync(browser, consent);
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        Assert.Equal("original-key", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    [Fact]
    public async Task 自動発行は同時のログインでも1回だけ発行し両方が同じキーで進む()
    {
        var store = new SqliteKeyStore { Delay = TimeSpan.FromMilliseconds(200) };
        using var factory = AutoIssueFactory(store);
        using var first = factory.Browser();
        using var second = factory.Browser();
        var pages = await Task.WhenAll(PasswordPostAsync(first, "alice", GoodPassword), PasswordPostAsync(second, "alice", GoodPassword));
        Assert.All(pages, page => Assert.Contains("name=\"ticket\"", page));
        Assert.Equal(1, store.Updated);
        Assert.Single(EvidenceLines(factory), line => line.GetProperty("event").GetString() == "issued");
        var key = factory.ReadApiKey(1);
        foreach (var (browser, page) in new[] { (first, pages[0]), (second, pages[1]) })
        {
            var (_, access) = await ApproveToTokenAsync(browser, page);
            using var mcp = await browser.SendAsync(McpRequest(access));
            Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        }

        Assert.Equal([key, key], factory.Upstream.Keys);
    }

    [Fact]
    public async Task 自動発行は別の台や経路で先に発行されたキーを上書きせずそのキーで進む()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store);
        // 判定から UPDATE までの間に、別の台（または利用者自身）が発行した状況。
        store.BeforeUpdate = () => factory.ChangeUser("ApiKey", "other-route-key");
        using var browser = factory.Browser();
        var consent = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.Equal("other-route-key", factory.ReadApiKey(1));
        Assert.Equal(0, store.Updated);
        Assert.Equal(["attempt", "skipped"], EvidenceLines(factory).Select(line => line.GetProperty("event").GetString()));
        var (_, access) = await ApproveToTokenAsync(browser, consent);
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(["other-route-key"], factory.Upstream.Keys);
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2020-01-01 00:00:00")]
    [InlineData("UserSettings", "{\"DisableApi\":true}")]
    public async Task 自動発行は無効ロック期限切れAPI禁止の利用者に発行しない(string column, string value)
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store);
        factory.ChangeUser(column, value);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    [Fact]
    public async Task 自動発行は許可拒否リストで拒否された利用者に発行しない()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store, o => o.ConnectionAccess.Deny.UserIds = [1]);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Contains("このアカウントはラッパーを利用できません", page);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    [Theory]
    [InlineData("UPDATE Tenants SET DisableApi = 1")]
    [InlineData("DELETE FROM Tenants")]
    public async Task 自動発行はテナントでAPIが禁止か行がなければ発行しない(string sql)
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store);
        factory.Sql(sql);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Contains(MissingKeyText, page);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    [Fact]
    public async Task 自動発行は既定では無効で発行の案内を出し書き込みの部品を登録しない()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store, enabled: false);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains(MissingKeyText, page);
        Assert.Null(factory.Services.GetService<LoginApiKeyIssuer>());
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.False(File.Exists(EvidencePath(factory)));
    }

    [Fact]
    public async Task 自動発行は証左を書けなければ発行しない()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store);
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        // 起動（置き場の作成）のあとで、証左のファイルをほかから排他で開いておく。
        using (new FileStream(EvidencePath(factory), FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            var result = await PasswordPostAsync(browser, "alice", GoodPassword, page);
            Assert.DoesNotContain("name=\"ticket\"", result);
            Assert.Contains("API キーを発行できなかったか", result);
        }

        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
    }

    [Fact]
    public async Task 自動発行はDBの更新に失敗すると発行の失敗を出し例外の内容を残さない()
    {
        var logs = new CapturingLogs();
        var store = new SqliteKeyStore { BeforeUpdate = () => throw new InvalidOperationException("Password=leaked-in-message") };
        using var factory = AutoIssueFactory(store, logs: logs);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("API キーを発行できなかったか", page);
        Assert.Equal("", factory.ReadApiKey(1));
        var lines = EvidenceLines(factory);
        Assert.Equal(["attempt", "failed"], lines.Select(line => line.GetProperty("event").GetString()));
        Assert.Equal(nameof(InvalidOperationException), lines[1].GetProperty("errorType").GetString());
        Assert.DoesNotContain("leaked-in-message", EvidenceText(factory));
        Assert.DoesNotContain("leaked-in-message", string.Join("\n", logs.Messages));
    }

    [Fact]
    public async Task 自動発行はTOTPの2段階目が通るまで発行しない()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store, o => o.PasswordLogin.Totp.Enabled = true);
        factory.Sql("ALTER TABLE Users ADD COLUMN SecretKey TEXT");
        factory.Sql($"UPDATE Users SET SecretKey = '{TotpSecretBase32}', EnableSecretKey = 1 WHERE UserId = 1");
        using var browser = factory.Browser();
        var totpPage = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"code\"", totpPage);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);

        var consent = await TotpPostAsync(browser, totpPage, CurrentTotp());
        Assert.Contains("name=\"ticket\"", consent);
        Assert.Equal(1, store.Updated);
        var (_, access) = await ApproveToTokenAsync(browser, consent);
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal([factory.ReadApiKey(1)], factory.Upstream.Keys);
    }

    [Fact]
    public async Task 自動発行はWindowsのログインでも発行し経路を証左に残す()
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store, o =>
        {
            o.LoginModes = ["Windows"];
            o.Windows.Provider = WindowsLoginProvider.Iis;
        }, services: s => s.AddAuthentication().AddScheme<AuthenticationSchemeOptions, FakeWindowsHandler>(WindowsLoginOptions.IisScheme, _ => { }));
        factory.Sql(@"INSERT INTO Users VALUES (1, 10, 'CORP\user-a', NULL, '', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);");
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        var body = await BodyAsync(response);
        Assert.Contains("name=\"ticket\"", body);
        var key = factory.ReadApiKey(10);
        Assert.Matches("^[0-9a-f]{128}$", key);
        Assert.DoesNotContain(key, body);
        var issued = Assert.Single(EvidenceLines(factory), line => line.GetProperty("event").GetString() == "issued");
        Assert.Equal("login_windows", issued.GetProperty("route").GetString());
        Assert.Equal(10, issued.GetProperty("userId").GetInt32());
    }

    [Fact]
    public async Task 自動発行はOIDCのログインでも発行しIdPのIDを証左に残す()
    {
        await using var idp = await FakeIdp.StartAsync();
        idp.Subject = "bob";
        var store = new SqliteKeyStore();
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.ConnectionStringVariable, "Host=test-only;Username=wrapper_writer");
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.HmacSecretVariable, AutoIssueSecretHex);
        using var factory = OidcFactory(idp, o =>
        {
            o.AutoIssueApiKey.Enabled = true;
            o.AutoIssueApiKey.EvidenceLogPath = AutoIssueEvidence;
        }, services: s =>
        {
            s.RemoveAll<IApiKeyStore>();
            s.AddSingleton<IApiKeyStore>(store);
        });
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "", 3);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent);
        var key = factory.ReadApiKey(3);
        Assert.Matches("^[0-9a-f]{128}$", key);
        var issued = Assert.Single(EvidenceLines(factory), line => line.GetProperty("event").GetString() == "issued");
        Assert.Equal("login_oidc", issued.GetProperty("route").GetString());
        Assert.False(string.IsNullOrEmpty(issued.GetProperty("provider").GetString()));
        await OidcMcpAsync(factory, browser, result.Body);
        Assert.Equal([key], factory.Upstream.Keys);
    }

    // 本番の AdoApiKeyStore と同じ条件付き UPDATE（キーが空のときだけ）を、試験の SQLite の Users へ行う。
    private sealed class SqliteKeyStore : IApiKeyStore
    {
        private int _calls;
        private int _updated;
        public Func<SqliteConnection>? Connect { get; set; }
        public Action? BeforeUpdate { get; set; }
        public TimeSpan Delay { get; set; }
        public int Calls => _calls;
        public int Updated => _updated;

        public async Task<bool> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            if (Delay > TimeSpan.Zero)
            {
                await Task.Delay(Delay, cancellationToken);
            }

            BeforeUpdate?.Invoke();
            using var connection = Connect!();
            await connection.OpenAsync(cancellationToken);
            using var command = connection.CreateCommand();
            command.CommandText = "UPDATE Users SET ApiKey = @apiKey WHERE TenantId = @tenant AND UserId = @userId AND (ApiKey IS NULL OR ApiKey = '')";
            command.Parameters.AddWithValue("@apiKey", apiKey);
            command.Parameters.AddWithValue("@tenant", tenantId);
            command.Parameters.AddWithValue("@userId", userId);
            var rows = await command.ExecuteNonQueryAsync(cancellationToken);
            if (rows == 1)
            {
                Interlocked.Increment(ref _updated);
            }

            return rows == 1;
        }
    }
}
