using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ログイン中の API キーの自動発行（規約 7 の特例 2(c)、#388）の通しの試験。
// 書き込みは本番と同じ条件付き UPDATE（ApiKey と UpdatedTime）を SQLite の Users へ行う差し替えのストアで代用し、実際の DBMS では _development/tests で確かめる。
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
                AddTraceLogs(s, logs);
            }

            services?.Invoke(s);
        });
        AddIssueColumns(factory);
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "");
        return factory;
    }

    // 判定（本体と同じ API 可否）と書き込み（UpdatedTime）に使う列を、試験の Users・Tenants へ足す。
    private static void AddIssueColumns(BridgeFactory factory) => factory.Sql("""
        ALTER TABLE Users ADD COLUMN AllowApi INTEGER DEFAULT 0;
        ALTER TABLE Users ADD COLUMN TimeZone TEXT NULL;
        ALTER TABLE Users ADD COLUMN UpdatedTime TEXT NULL;
        ALTER TABLE Tenants ADD COLUMN ContractDeadline TEXT NULL;
        """);

    private static string EvidencePath(BridgeFactory factory) => Path.Combine(factory.Root, "App_Data", "Wrapper", "apikey-auto-issue.jsonl");

    private static List<JsonElement> EvidenceLines(BridgeFactory factory)
        => EvidenceText(factory).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonDocument.Parse(line).RootElement.Clone()).ToList();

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

    private static string? Outcome(JsonElement line) => line.GetProperty("outcome").GetString();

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

    private static string? UserValue(BridgeFactory factory, string column, int userId = 1)
    {
        using var connection = factory.UsersConnection();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {column} FROM Users WHERE UserId = {userId}";
        return command.ExecuteScalar() is { } value and not DBNull ? value.ToString() : null;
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
        // 書くのは ApiKey と UpdatedTime（DB の現在時刻）だけ（McpServer と同じ）。
        Assert.False(string.IsNullOrEmpty(UserValue(factory, "UpdatedTime")));

        var (payload, access) = await ApproveToTokenAsync(browser, consent);
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal([key], factory.Upstream.Keys);

        // 証左: 発行の前に attempt、後に result の 2 行。行ごとに seq・prev・mac で連鎖し、キーはフィンガープリントだけを残す。
        var lines = EvidenceLines(factory);
        Assert.Equal(["attempt", "result"], lines.Select(line => line.GetProperty("phase").GetString()));
        Assert.All(lines, line =>
        {
            Assert.Equal("login_local", line.GetProperty("route").GetString());
            Assert.Equal("self:1/1", line.GetProperty("actor").GetString());
            Assert.Equal(1, line.GetProperty("tenantId").GetInt32());
            Assert.Equal(1, line.GetProperty("userId").GetInt32());
            Assert.Equal(16, line.GetProperty("correlationId").GetString()!.Length);
        });
        Assert.Equal([1L, 2L], lines.Select(line => line.GetProperty("seq").GetInt64()));
        Assert.Equal(EvidenceLog.Genesis, lines[0].GetProperty("prev").GetString());
        Assert.Equal("Issued", Outcome(lines[1]));
        Assert.Equal(["ApiKey", "UpdatedTime"], lines[1].GetProperty("columns").EnumerateArray().Select(c => c.GetString()));
        var secret = KeyFingerprint.ParseSecret(AutoIssueSecretHex)!;
        Assert.Equal(KeyFingerprint.Compute(secret, key), lines[1].GetProperty("fingerprint").GetString());
        Assert.Null(EvidenceLog.Verify(EvidencePath(factory), secret));

        AssertFrameworkDetailCollected(logs);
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
        Assert.Single(EvidenceLines(factory), line => Outcome(line) == "Issued");
        Assert.Null(EvidenceLog.Verify(EvidencePath(factory), KeyFingerprint.ParseSecret(AutoIssueSecretHex)!));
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
        var lines = EvidenceLines(factory);
        Assert.Equal(["attempt", "result"], lines.Select(line => line.GetProperty("phase").GetString()));
        Assert.Equal("AlreadyIssued", Outcome(lines[1]));
        Assert.Equal(0, lines[1].GetProperty("rows").GetInt32());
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

    // 本体と McpServer の判定: テナントの DisableApi は利用者の AllowApi で上書きでき、利用者の DisableApi・契約の期限と Api は上書きできない。
    [Theory]
    [InlineData("UPDATE Tenants SET DisableApi = 1")]
    [InlineData("UPDATE Tenants SET ContractDeadline = '2020-01-01 00:00:00'")]
    [InlineData("UPDATE Tenants SET ContractSettings = '{\"Api\":false}'")]
    [InlineData("UPDATE Users SET AllowApi = 1; UPDATE Tenants SET ContractSettings = '{\"Api\":false}'")]
    public async Task 自動発行はテナントや契約でAPIが禁止なら発行しない(string sql)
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

    [Theory]
    [InlineData("DELETE FROM Tenants")]
    [InlineData("UPDATE Users SET AllowApi = 1; UPDATE Tenants SET DisableApi = 1")]
    [InlineData("UPDATE Tenants SET ContractDeadline = '2099-01-01 00:00:00', ContractSettings = '{\"Api\":true}'")]
    public async Task 自動発行はテナントの行がなくても本体と同じく発行しテナントの禁止はAllowApiで上書きでき期限内の契約でも発行する(string sql)
    {
        var store = new SqliteKeyStore();
        using var factory = AutoIssueFactory(store);
        factory.Sql(sql);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("name=\"ticket\"", page);
        Assert.Matches("^[0-9a-f]{128}$", factory.ReadApiKey(1));
        Assert.Equal(1, store.Updated);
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
        var store = new SqliteKeyStore { BeforeUpdate = () => throw new SqliteException("Password=leaked-in-message", 1) };
        using var factory = AutoIssueFactory(store, logs: logs);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("API キーを発行できなかったか", page);
        Assert.Equal("", factory.ReadApiKey(1));
        var lines = EvidenceLines(factory);
        Assert.Equal(["attempt", "error"], lines.Select(line => line.GetProperty("phase").GetString()));
        Assert.Equal("DatabaseError", Outcome(lines[1]));
        Assert.Equal(nameof(SqliteException), lines[1].GetProperty("reason").GetString());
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
        Assert.All(EvidenceLines(factory), line => Assert.Equal("login_local", line.GetProperty("route").GetString()));
        var (_, access) = await ApproveToTokenAsync(browser, consent);
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal([factory.ReadApiKey(1)], factory.Upstream.Keys);
    }

    [Theory]
    [InlineData(LdapOutcome.Authenticated, "any-ldap-password", "login_ldap")]
    [InlineData(LdapOutcome.Failed, GoodPassword, "login_local")]
    public async Task 自動発行はパスワードのモードでLDAPとローカルのどちらで通ったかを経路に残す(LdapOutcome outcome, string password, string route)
    {
        var store = new SqliteKeyStore();
        var ldap = new FakeLdap { Outcome = outcome };
        using var factory = AutoIssueFactory(store, o =>
        {
            o.PasswordLogin.Provider = "LDAP+Local";
            o.PasswordLogin.Ldap.LdapSearchRoot = "ldaps://ldap.test/dc=example,dc=com";
        }, services: s =>
        {
            s.RemoveAll<ILdapAuthenticator>();
            s.AddSingleton<ILdapAuthenticator>(ldap);
        });
        using var browser = factory.Browser();
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "alice", password));
        Assert.Equal(1, store.Updated);
        var lines = EvidenceLines(factory);
        Assert.Equal(2, lines.Count);
        Assert.All(lines, line => Assert.Equal(route, line.GetProperty("route").GetString()));
        Assert.DoesNotContain(password, EvidenceText(factory));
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
        factory.Sql(@"INSERT INTO Users (TenantId, UserId, LoginId, Password, ApiKey, Disabled, Lockout, LoginExpirationPeriod, EnableSecretKey, DeptId)
            VALUES (1, 10, 'CORP\user-a', NULL, '', 0, 0, 0, 1, 0);");
        using var browser = factory.Browser();
        var (response, _) = await WindowsRunAsync(browser, @"Negotiate|CORP\user-a");
        var body = await BodyAsync(response);
        Assert.Contains("name=\"ticket\"", body);
        var key = factory.ReadApiKey(10);
        Assert.Matches("^[0-9a-f]{128}$", key);
        Assert.DoesNotContain(key, body);
        var issued = Assert.Single(EvidenceLines(factory), line => Outcome(line) == "Issued");
        Assert.Equal("login_windows", issued.GetProperty("route").GetString());
        Assert.Equal(10, issued.GetProperty("userId").GetInt32());
    }

    [Fact]
    public async Task 自動発行はOIDCのログインでも発行しIdPの経路を証左に残す()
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
        AddIssueColumns(factory);
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "", 3);
        using var browser = factory.Browser();
        var result = await OidcRunAsync(browser, AuthorizationUrl());
        Assert.True(result.ReachedConsent);
        var key = factory.ReadApiKey(3);
        Assert.Matches("^[0-9a-f]{128}$", key);
        var issued = Assert.Single(EvidenceLines(factory), line => Outcome(line) == "Issued");
        Assert.Equal("login_idp_oidc", issued.GetProperty("route").GetString());
        await OidcMcpAsync(factory, browser, result.Body);
        Assert.Equal([key], factory.Upstream.Keys);
    }

    // SAML のログイン（#397）。NameID の alice（UserId 1）を本人として、同じ表（発行する・発行済み・拒否・API 禁止）を確かめる。
    private static BridgeFactory SamlAutoIssueFactory(FakeSamlIdp idp, SqliteKeyStore store, Action<BridgeOptions>? configure = null)
    {
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.ConnectionStringVariable, "Host=test-only;Username=wrapper_writer");
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.HmacSecretVariable, AutoIssueSecretHex);
        var factory = SamlFactory(idp, o =>
        {
            o.AutoIssueApiKey.Enabled = true;
            o.AutoIssueApiKey.EvidenceLogPath = AutoIssueEvidence;
            configure?.Invoke(o);
        }, services: s =>
        {
            s.RemoveAll<IApiKeyStore>();
            s.AddSingleton<IApiKeyStore>(store);
        });
        AddIssueColumns(factory);
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "");
        return factory;
    }

    [Fact]
    public async Task 自動発行はSAMLのログインでも発行し経路を証左にlogin_idp_samlと残す()
    {
        using var idp = new FakeSamlIdp();
        var store = new SqliteKeyStore();
        using var factory = SamlAutoIssueFactory(idp, store);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, request => idp.Response(request.Id));
        Assert.True(ReachedSamlConsent(body), body);
        var key = factory.ReadApiKey(1);
        Assert.Matches("^[0-9a-f]{128}$", key);
        Assert.DoesNotContain(key, body);
        var issued = Assert.Single(EvidenceLines(factory), line => Outcome(line) == "Issued");
        Assert.Equal("login_idp_saml", issued.GetProperty("route").GetString());
        Assert.Equal(1, issued.GetProperty("userId").GetInt32());
        await OidcMcpAsync(factory, browser, body);
        Assert.Equal([key], factory.Upstream.Keys);
    }

    [Fact]
    public async Task 自動発行はIdentityProvidersのSAMLのログインでも発行し経路を証左にlogin_idp_samlと残す()
    {
        using var idp = new FakeSamlIdp();
        var store = new SqliteKeyStore();
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.ConnectionStringVariable, "Host=test-only;Username=wrapper_writer");
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.HmacSecretVariable, AutoIssueSecretHex);
        // 選択画面が出るように 2 件登録する。接頭辞で alice は s-alice に対応付く。
        using var other = new FakeSamlIdp();
        using var factory = MultiFactory([SamlEntry(idp, "sigma", "Sigma", "s-"), SamlEntry(other, "beta", "Beta", "b-", SamlEntityB, SamlSsoB)], configure: o =>
        {
            o.AutoIssueApiKey.Enabled = true;
            o.AutoIssueApiKey.EvidenceLogPath = AutoIssueEvidence;
        }, services: s =>
        {
            s.RemoveAll<IApiKeyStore>();
            s.AddSingleton<IApiKeyStore>(store);
        });
        AddIssueColumns(factory);
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "");
        factory.ChangeUser("LoginId", "s-alice");
        using var browser = factory.Browser();
        var screen = await IdpScreenAsync(browser);
        var request = await SamlLegAsync(browser, StartUrl(screen, "/account/saml/sigma"));
        var body = await SamlAcsBodyAsync(browser, "/account/saml/sigma/acs", SamlReply(idp, request, "sigma"), request.RelayState);
        Assert.True(ReachedSamlConsent(body), body);
        var key = factory.ReadApiKey(1);
        Assert.Matches("^[0-9a-f]{128}$", key);
        var issued = Assert.Single(EvidenceLines(factory), line => Outcome(line) == "Issued");
        Assert.Equal("login_idp_saml", issued.GetProperty("route").GetString());
        await OidcMcpAsync(factory, browser, body);
        Assert.Equal([key], factory.Upstream.Keys);
    }

    [Fact]
    public async Task 自動発行はSAMLでもキーがある利用者には発行せず既存のキーを使う()
    {
        using var idp = new FakeSamlIdp();
        var store = new SqliteKeyStore();
        using var factory = SamlAutoIssueFactory(idp, store);
        factory.ChangeUser("ApiKey", "original-key");
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, request => idp.Response(request.Id));
        Assert.True(ReachedSamlConsent(body), body);
        await OidcMcpAsync(factory, browser, body);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        Assert.Equal("original-key", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    [Fact]
    public async Task 自動発行はSAMLでも既定では無効で未発行の利用者は同意へ進めない()
    {
        using var idp = new FakeSamlIdp();
        var store = new SqliteKeyStore();
        using var factory = SamlAutoIssueFactory(idp, store, o => o.AutoIssueApiKey.Enabled = false);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, request => idp.Response(request.Id));
        Assert.False(ReachedSamlConsent(body), body);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
    }

    [Theory]
    [InlineData("UPDATE Users SET Disabled = 1")]
    [InlineData("UPDATE Users SET Lockout = 1")]
    [InlineData("UPDATE Users SET UserSettings = '{\"DisableApi\":true}'")]
    [InlineData("UPDATE Tenants SET DisableApi = 1")]
    public async Task 自動発行はSAMLでも無効ロックAPI禁止の利用者に発行しない(string sql)
    {
        using var idp = new FakeSamlIdp();
        var store = new SqliteKeyStore();
        using var factory = SamlAutoIssueFactory(idp, store);
        factory.Sql(sql);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, request => idp.Response(request.Id));
        Assert.False(ReachedSamlConsent(body), body);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    [Fact]
    public async Task 自動発行はSAMLでも許可拒否リストで拒否された利用者に発行しない()
    {
        using var idp = new FakeSamlIdp();
        var store = new SqliteKeyStore();
        using var factory = SamlAutoIssueFactory(idp, store, o => o.ConnectionAccess.Deny.UserIds = [1]);
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, request => idp.Response(request.Id));
        Assert.False(ReachedSamlConsent(body), body);
        Assert.Equal("", factory.ReadApiKey(1));
        Assert.Equal(0, store.Calls);
        Assert.Empty(EvidenceLines(factory));
    }

    // 本番の AdoApiKeyStore と同じ手順（キーが空かの確認、同じ値の有無、キーが空のときだけの条件付き UPDATE）を、試験の SQLite の Users へ行う。
    private sealed class SqliteKeyStore : IApiKeyStore
    {
        private int _calls;
        private int _updated;
        public Func<SqliteConnection>? Connect { get; set; }
        public Action? BeforeUpdate { get; set; }
        public TimeSpan Delay { get; set; }
        public int Calls => _calls;
        public int Updated => _updated;

        public async Task<KeyState> ProbeAsync(int tenantId, int userId, CancellationToken cancellationToken)
        {
            using var connection = Connect!();
            await connection.OpenAsync(cancellationToken);
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT ApiKey FROM Users WHERE TenantId = @tenant AND UserId = @userId";
            command.Parameters.AddWithValue("@tenant", tenantId);
            command.Parameters.AddWithValue("@userId", userId);
            using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return KeyState.NotFound;
            }

            return reader.IsDBNull(0) || string.IsNullOrEmpty(reader.GetString(0)) ? KeyState.Empty : KeyState.Present;
        }

        public async Task<bool> KeyExistsAsync(string apiKey, CancellationToken cancellationToken)
        {
            using var connection = Connect!();
            await connection.OpenAsync(cancellationToken);
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM Users WHERE ApiKey = @apiKey";
            command.Parameters.AddWithValue("@apiKey", apiKey);
            return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken)) > 0;
        }

        public async Task<int> TrySetAsync(int tenantId, int userId, string apiKey, CancellationToken cancellationToken)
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
            command.CommandText = "UPDATE Users SET ApiKey = @apiKey, UpdatedTime = CURRENT_TIMESTAMP "
                + "WHERE TenantId = @tenant AND UserId = @userId AND (ApiKey IS NULL OR ApiKey = '')";
            command.Parameters.AddWithValue("@apiKey", apiKey);
            command.Parameters.AddWithValue("@tenant", tenantId);
            command.Parameters.AddWithValue("@userId", userId);
            var rows = await command.ExecuteNonQueryAsync(cancellationToken);
            if (rows == 1)
            {
                Interlocked.Increment(ref _updated);
            }

            return rows;
        }
    }
}
