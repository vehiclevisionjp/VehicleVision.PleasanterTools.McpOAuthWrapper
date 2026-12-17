using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using VehicleVision.PleasanterTools.SessionLink;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 許可・拒否リスト（#213）の試験。評価の部品そのものは ApiKeyIssuer.Tests の AccessEvaluatorTests が確かめる。
// ここでは、ラッパーの各地点（許可画面の前・コードの発行・トークンの更新・MCP 通信）と各ログインモードでの効き方を確かめる。
public sealed partial class BridgeFlowTests
{
    // 試験の利用者: alice(1, 組織 10)、shared(2, 組織 0)、bob(3, 組織 20)。
    private const string DeniedMessage = "このアカウントはラッパーを利用できません。管理者へ確認してください。";

    private static BridgeFactory RulesFactory(Action<BridgeAccessRulesOptions> rules, CapturingLogs? logs = null,
        Action<BridgeOptions>? more = null, Action<IServiceCollection>? services = null)
    {
        var factory = new BridgeFactory(configure: o =>
        {
            rules(o.ConnectionAccess);
            more?.Invoke(o);
        }, configureServices: s =>
        {
            if (logs is not null)
            {
                s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
            }

            services?.Invoke(s);
        });
        factory.Sql("UPDATE Users SET DeptId = 10 WHERE UserId = 1; UPDATE Users SET DeptId = 20 WHERE UserId = 3;");
        return factory;
    }

    private static async Task<string> ApiKeyLoginAsync(HttpClient browser, string apiKey)
    {
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        using var response = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = apiKey });
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    private static bool ReachedConsent(string html) => html.Contains("name=\"ticket\"");

    private static PleasanterUser Person(int userId, int deptId = 0) => new(1, userId, "login", "key", false, false, null, 0, null, deptId);

    [Fact]
    public async Task 規則がなければ誰でも通りDBへグループの問い合わせもしない()
    {
        var groups = new CountingGroupStore();
        using var factory = RulesFactory(_ => { }, services: s => s.AddSingleton<IPleasanterGroupStore>(groups));
        using var browser = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(browser, "original-key")));
        Assert.Equal(0, groups.Calls);
    }

    [Fact]
    public async Task 拒否した利用者は許可画面の前で理由を区別せず断られ分類と数値のIDだけがログに残る()
    {
        var logs = new CapturingLogs();
        using var factory = RulesFactory(r => r.Deny.UserIds = [1], logs: logs);
        using var browser = factory.Browser();
        var page = await ApiKeyLoginAsync(browser, "original-key");
        Assert.False(ReachedConsent(page));
        Assert.Contains(DeniedMessage, page);
        Assert.DoesNotContain("original-key", page);
        // 拒否の理由（利用者・許可の外）が違っても、画面は同じ文言。
        using var otherReason = RulesFactory(r => r.Allow.UserIds = [99]);
        using var otherBrowser = otherReason.Browser();
        Assert.Contains(DeniedMessage, await ApiKeyLoginAsync(otherBrowser, "original-key"));
        var line = Assert.Single(logs.Messages, m => m.Contains("許可・拒否リストにより接続を拒否しました"));
        Assert.Contains("DeniedUser", line);
        Assert.Contains("UserId 1", line);
        // ここで確かめるのは許可・拒否の判定のログ（MVC のトレースの引数のログは対象外）。
        var all = string.Concat(logs.Messages.Where(m => m.Contains("許可・拒否リスト")));
        Assert.DoesNotContain("alice", all);
        Assert.DoesNotContain("original-key", all);
        using var bob = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(bob, "bob-key")));
    }

    [Fact]
    public async Task 許可の一覧があれば外の人は拒否され拒否は許可に勝つ()
    {
        using var onlyAlice = RulesFactory(r => r.Allow.UserIds = [1]);
        using (var a = onlyAlice.Browser())
        {
            Assert.True(ReachedConsent(await ApiKeyLoginAsync(a, "original-key")));
        }

        using (var b = onlyAlice.Browser())
        {
            Assert.False(ReachedConsent(await ApiKeyLoginAsync(b, "bob-key")));
        }

        using var both = RulesFactory(r => { r.Allow.UserIds = [1]; r.Deny.DeptIds = [10]; });
        using var c = both.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(c, "original-key")));
    }

    [Fact]
    public async Task 組織で許可でき組織のない利用者は組織の規則に一致しない()
    {
        using var factory = RulesFactory(r => r.Allow.DeptIds = [20]);
        using (var bob = factory.Browser())
        {
            Assert.True(ReachedConsent(await ApiKeyLoginAsync(bob, "bob-key")));
        }

        using var alice = factory.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
    }

    [Fact]
    public async Task テナントの規則は設定のテナントに対して効く()
    {
        using var deny = RulesFactory(r => r.Deny.TenantIds = [1]);
        using (var a = deny.Browser())
        {
            Assert.False(ReachedConsent(await ApiKeyLoginAsync(a, "original-key")));
        }

        using var allow = RulesFactory(r => r.Allow.TenantIds = [1]);
        using var b = allow.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(b, "original-key")));
    }

    [Fact]
    public async Task 入れ子のグループの子の所属者は親の規則に当てはまり循環しても止まる()
    {
        using var factory = RulesFactory(r => r.Deny.GroupIds = [100]);
        // 100 の子が 101、101 の子が 102、102 の子が 100（循環）。alice(1) は 102 の直接の所属者。
        factory.Sql("""
            INSERT INTO Groups VALUES (1, 100, 0), (1, 101, 0), (1, 102, 0);
            INSERT INTO GroupChildren VALUES (100, 101), (101, 102), (102, 100);
            INSERT INTO GroupMembers VALUES (102, 0, 1, 0);
            """);
        using var alice = factory.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
        // bob は組織(20)としての所属。
        factory.Sql("INSERT INTO GroupMembers VALUES (101, 20, 0, 0);");
        using var bob = factory.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(bob, "bob-key")));
        // どのグループにも属さない利用者は通る。
        using var other = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(other, "shared-key")));
    }

    [Fact]
    public async Task 許可のグループも入れ子をたどる()
    {
        using var factory = RulesFactory(r => r.Allow.GroupIds = [100]);
        factory.Sql("""
            INSERT INTO Groups VALUES (1, 100, 0), (1, 101, 0);
            INSERT INTO GroupChildren VALUES (100, 101);
            INSERT INTO GroupMembers VALUES (101, 0, 1, 0);
            """);
        using var alice = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
        using var bob = factory.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(bob, "bob-key")));
    }

    [Fact]
    public async Task ChildGroupの展開済みの行は使わず親子関係から自分で展開する()
    {
        using var factory = RulesFactory(r => r.Deny.GroupIds = [100]);
        factory.Sql("""
            INSERT INTO Groups VALUES (1, 100, 0), (1, 101, 0);
            INSERT INTO GroupChildren VALUES (100, 101);
            INSERT INTO GroupMembers VALUES (100, 0, 1, 1);
            """);
        using var alice = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
    }

    [Fact]
    public async Task 無効なグループは判定に使わず別のテナントのグループも見ない()
    {
        using var factory = RulesFactory(r => r.Deny.GroupIds = [100, 300]);
        factory.Sql("""
            INSERT INTO Groups VALUES (1, 100, 1), (2, 300, 0);
            INSERT INTO GroupMembers VALUES (100, 0, 1, 0), (300, 0, 1, 0);
            """);
        using var alice = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
    }

    [Fact]
    public async Task グループの展開が上限を超えたら安全側で拒否する()
    {
        using var factory = RulesFactory(r => { r.Deny.GroupIds = [999]; r.MaxGroupDepth = 2; });
        factory.Sql("""
            INSERT INTO Groups VALUES (1, 1, 0), (1, 2, 0), (1, 3, 0), (1, 4, 0);
            INSERT INTO GroupChildren VALUES (2, 1), (3, 2), (4, 3);
            INSERT INTO GroupMembers VALUES (1, 0, 1, 0);
            """);
        using var alice = factory.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
    }

    [Fact]
    public async Task 通信中は次の要求から403になり更新トークンも拒否し許可へ戻せば通る()
    {
        using var factory = RulesFactory(r => r.Deny.GroupIds = [200]);
        factory.Sql("INSERT INTO Groups VALUES (1, 200, 0);");
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        factory.Sql("INSERT INTO GroupMembers VALUES (200, 0, 1, 0);");
        using var denied = await browser.SendAsync(McpRequest(tokens.AccessToken));
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        var problem = await denied.Content.ReadAsStringAsync();
        Assert.DoesNotContain("original-key", problem);
        // traceId はランダムな 16 進で「200」を含み得るため、確認の対象から除く。
        var withoutTrace = System.Text.RegularExpressions.Regex.Replace(problem, """"traceId"\s*:\s*"[^"]*"""", string.Empty);
        Assert.DoesNotContain("200", withoutTrace);
        var refresh = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = tokens.RefreshToken }));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Equal("invalid_grant", JsonDocument.Parse(await refresh.Content.ReadAsStringAsync()).RootElement.GetProperty("error").GetString());
        // 許可へ戻すと、同じトークンが次の要求から通る（既定では保持しないので即時）。
        factory.Sql("DELETE FROM GroupMembers WHERE GroupId = 200;");
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
    }

    [Fact]
    public async Task 同意のあとに拒否になったらコードを発行しない()
    {
        using var factory = RulesFactory(r => r.Deny.GroupIds = [200]);
        factory.Sql("INSERT INTO Groups VALUES (1, 200, 0);");
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        using var login = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        var consent = await login.Content.ReadAsStringAsync();
        Assert.True(ReachedConsent(consent));
        factory.Sql("INSERT INTO GroupMembers VALUES (200, 0, 1, 0);");
        using var approval = await PostAsync(browser, url, consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        using var final = await browser.GetAsync(approval.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, final.StatusCode);
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(final.Headers.Location!.Query);
        Assert.Equal("access_denied", query["error"]);
        Assert.False(query.ContainsKey("code"));
    }

    [Fact]
    public async Task 共通用に作ったアカウントも本人として判定する()
    {
        using var factory = RulesFactory(r => r.Allow.UserIds = [2]);
        using var browser = factory.Browser();
        Assert.True(ReachedConsent(await ApiKeyLoginAsync(browser, "shared-key")));
        using var alice = factory.Browser();
        Assert.False(ReachedConsent(await ApiKeyLoginAsync(alice, "original-key")));
    }

    [Fact]
    public async Task ID_パスワードモードでも許可画面の前に拒否する()
    {
        using var factory = PasswordFactory(configure: o => o.ConnectionAccess.Deny.UserIds = [3]);
        using var browser = factory.Browser();
        var denied = await PasswordPostAsync(browser, "bob", GoodPassword);
        Assert.False(ReachedConsent(denied));
        Assert.Contains(DeniedMessage, denied);
        using var ok = factory.Browser();
        Assert.True(ReachedConsent(await PasswordPostAsync(ok, "alice", GoodPassword)));
    }

    [Fact]
    public async Task ログイン再利用モードでも許可画面の前に拒否する()
    {
        var verifier = new FakeVerifier(new SessionResult(SessionCheck.Verified, 3, "bob", 1));
        using var factory = SessionFactory(verifier, configure: o => o.ConnectionAccess.Deny.UserIds = [3]);
        using var browser = SessionBrowser(factory);
        var page = WebUtility.HtmlDecode(await PageAsync(browser, await SessionLandingAsync(browser)));
        Assert.False(ReachedConsent(page));
        Assert.Contains(DeniedMessage, page);
        verifier.Result = Alice;
        using var alice = SessionBrowser(factory);
        Assert.True(ReachedConsent(await PageAsync(alice, await SessionLandingAsync(alice))));
    }

    [Fact]
    public async Task 組織の列は規則が組織かグループを使うときだけ読む()
    {
        var path = Path.Combine(Path.GetTempPath(), "mcp-dept-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            await using (var setup = new SqliteConnection($"Data Source={path}"))
            {
                await setup.OpenAsync();
                await using var create = setup.CreateCommand();
                // DeptId の列がない（列の権限を与えていない）Users。
                create.CommandText = "CREATE TABLE Users (TenantId INTEGER, UserId INTEGER, LoginId TEXT, ApiKey TEXT, Disabled INTEGER, Lockout INTEGER, "
                    + "LoginExpirationLimit TEXT, LoginExpirationPeriod INTEGER, LastLoginTime TEXT); INSERT INTO Users VALUES (1, 1, 'a', 'k', 0, 0, NULL, 0, NULL);";
                await create.ExecuteNonQueryAsync();
            }

            var rds = new RdsOptions { Dbms = "PostgreSQL" };
            var factory = new PathFactory(path);
            var plain = new PleasanterUserStore(factory, rds, new BridgeOptions());
            Assert.NotNull(await plain.FindByIdAsync(1, 1, default));
            var deptRules = new BridgeOptions { ConnectionAccess = { Deny = { DeptIds = [5] } } };
            await Assert.ThrowsAnyAsync<Exception>(() => new PleasanterUserStore(factory, rds, deptRules).FindByIdAsync(1, 1, default));
            var userRules = new BridgeOptions { ConnectionAccess = { Deny = { UserIds = [5] } } };
            Assert.NotNull(await new PleasanterUserStore(factory, rds, userRules).FindByIdAsync(1, 1, default));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            File.Delete(path);
        }
    }

    [Fact]
    public void 設定の綴りの間違いや数値でない値は黙って捨てずに起動を拒否する()
    {
        static IConfiguration Config(params (string, string)[] values) => new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Item1, v.Item2))).Build();
        AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Deny:UserIds:0", "5"), ("ConnectionAccess:Allow:GroupIds:0", "7"), ("ConnectionAccess:CacheSeconds", "30")));
        AccessRulesConfigCheck.Validate(Config());
        Assert.Throws<InvalidOperationException>(() => AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Deny:UserIds:0", "abc"))));
        Assert.Throws<InvalidOperationException>(() => AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Deny:UserId:0", "5"))));
        Assert.Throws<InvalidOperationException>(() => AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Denny:UserIds:0", "5"))));
        Assert.Throws<InvalidOperationException>(() => AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Deny:UserIds:0", "0"))));
        Assert.Throws<InvalidOperationException>(() => AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Deny:UserIds", "5"))));
        var ex = Assert.Throws<InvalidOperationException>(() => AccessRulesConfigCheck.Validate(Config(("ConnectionAccess:Deny:UserIds:0", "secret-looking"))));
        Assert.DoesNotContain("secret-looking", ex.Message);
        Assert.NotEmpty(new BridgeAccessRulesOptions { CacheSeconds = 301 }.Validate());
        Assert.NotEmpty(new BridgeAccessRulesOptions { MaxGroupDepth = 0 }.Validate());
    }

    [Theory]
    [InlineData("AccessRules:Deny:UserIds:0")]
    [InlineData("accessrules:deny:userids:0")]
    [InlineData("ACCESSRULES:Allow:TenantIds:0")]
    public void 旧名のAccessRulesが残っていれば起動時に拒否し新しい名前と移行を示す(string key)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection([new KeyValuePair<string, string?>(key, "5")]).Build();
        var ex = Assert.Throws<InvalidOperationException>(() => LegacyAccessRulesConfigCheck.Validate(config));
        Assert.Contains("ConnectionAccess", ex.Message);
        Assert.Contains("MCP_GENERAL_ConnectionAccess__", ex.Message);
        LegacyAccessRulesConfigCheck.Validate(new ConfigurationBuilder().AddInMemoryCollection(
            [new KeyValuePair<string, string?>("ConnectionAccess:Deny:UserIds:0", "5"), new KeyValuePair<string, string?>("Admin:AccessRules:Deny:UserIds:0", "5")]).Build());
    }

    [Fact]
    public void 旧名のAccessRulesは環境変数とJSONのどちらでも起動時に拒否し効かないまま起動しない()
    {
        var variable = "MCPTEST317_AccessRules__Deny__UserIds__0";
        Environment.SetEnvironmentVariable(variable, "5");
        try
        {
            var fromEnvironment = new ConfigurationBuilder().AddEnvironmentVariables("MCPTEST317_").Build();
            Assert.Throws<InvalidOperationException>(() => LegacyAccessRulesConfigCheck.Validate(fromEnvironment));
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }

        using var stream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("{ \"accessRules\": { \"Deny\": { \"UserIds\": [5] } } }"));
        var fromJson = new ConfigurationBuilder().AddJsonStream(stream).Build();
        Assert.Throws<InvalidOperationException>(() => LegacyAccessRulesConfigCheck.Validate(fromJson));
    }

    [Fact]
    public async Task グループ情報の保持は設定したときだけで期限が切れれば読み直す()
    {
        var store = new CountingGroupStore();
        var clock = new ManualClock();
        var gate = new AccessGate(new BridgeOptions { ConnectionAccess = { Deny = { GroupIds = [5] }, CacheSeconds = 30 } }, store, clock);
        var alice = Person(1, 10);
        Assert.True((await gate.CheckAsync(alice, default)).IsAllowed);
        Assert.True((await gate.CheckAsync(alice, default)).IsAllowed);
        Assert.Equal(1, store.DirectCalls);
        Assert.Equal(1, store.HierarchyCalls);
        store.Direct = [5];
        Assert.True((await gate.CheckAsync(alice, default)).IsAllowed);
        clock.Advance(TimeSpan.FromSeconds(31));
        var verdict = await gate.CheckAsync(alice, default);
        Assert.False(verdict.IsAllowed);
        Assert.Equal(AccessReason.DeniedGroup, verdict.Reason);
        var nocache = new AccessGate(new BridgeOptions { ConnectionAccess = { Deny = { GroupIds = [5] } } }, store, clock);
        store.DirectCalls = 0;
        await nocache.CheckAsync(alice, default);
        await nocache.CheckAsync(alice, default);
        Assert.Equal(2, store.DirectCalls);
    }

    [Fact]
    public async Task DBを読めないときは通さず例外にする()
    {
        var store = new CountingGroupStore { Fail = true };
        var gate = new AccessGate(new BridgeOptions { ConnectionAccess = { Deny = { GroupIds = [5] } } }, store);
        var alice = Person(1, 10);
        await Assert.ThrowsAsync<InvalidOperationException>(() => gate.CheckAsync(alice, default));
    }

    private sealed class PathFactory(string path) : IPleasanterConnectionFactory
    {
        public System.Data.Common.DbConnection Create() => new SqliteConnection($"Data Source={path}");
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset now = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan span) => now += span;
    }

    private sealed class CountingGroupStore : IPleasanterGroupStore
    {
        public int Calls => DirectCalls + HierarchyCalls;
        public int DirectCalls { get; set; }
        public int HierarchyCalls { get; set; }
        public bool Fail { get; set; }
        public IReadOnlyCollection<int> Direct { get; set; } = [];
        public GroupHierarchy Hierarchy { get; set; } = GroupHierarchy.Empty;

        public Task<IReadOnlyCollection<int>> ReadDirectGroupIdsAsync(int tenantId, int userId, int deptId, CancellationToken cancellationToken)
        {
            DirectCalls++;
            return Fail ? throw new InvalidOperationException("db") : Task.FromResult(Direct);
        }

        public Task<GroupHierarchy> ReadHierarchyAsync(int tenantId, CancellationToken cancellationToken)
        {
            HierarchyCalls++;
            return Task.FromResult(Hierarchy);
        }
    }
}
