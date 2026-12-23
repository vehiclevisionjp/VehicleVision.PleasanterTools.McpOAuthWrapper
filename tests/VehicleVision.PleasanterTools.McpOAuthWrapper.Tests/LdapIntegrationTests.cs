using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 実機の OpenLDAP に対する、NovellLdapAuthenticator の試験。環境変数 MCP_TEST_LDAP_DIR が無ければスキップする。
// 環境の作り方は _development/tests/password-mode/README.md（ldap-up.sh が ldap.env・ldap-ports.env・ldap-certs を作る）。
public sealed class LdapIntegrationTests
{
    private static readonly string? Directory_ = Environment.GetEnvironmentVariable("MCP_TEST_LDAP_DIR");

    private sealed class LdapFactAttribute : FactAttribute
    {
        public LdapFactAttribute()
        {
            if (string.IsNullOrEmpty(Directory_))
            {
                Skip = "MCP_TEST_LDAP_DIR が未設定のためスキップ（実機の OpenLDAP が必要）";
            }
        }
    }

    private static Dictionary<string, string> Env(string file) => File.ReadAllLines(Path.Combine(Directory_!, file))
        .Where(l => l.Contains('=')).ToDictionary(l => l[..l.IndexOf('=')], l => l[(l.IndexOf('=') + 1)..]);

    private sealed record Setup(Dictionary<string, string> Secrets, Dictionary<string, string> Ports);

    private static Setup Load() => new(Env("ldap.env"), Env("ldap-ports.env"));

    private static NovellLdapAuthenticator Create(Setup s, string root, string? ca = "ca.crt", string? syncPassword = null,
        string? syncUser = "cn=search,dc=example,dc=test", Action<PasswordLdapOptions>? configure = null, ILogger<NovellLdapAuthenticator>? logger = null)
    {
        var options = new BridgeOptions { LoginModes = ["Password"] };
        var ldap = options.PasswordLogin.Ldap;
        ldap.LdapSearchRoot = root;
        ldap.LdapSearchProperty = "uid";
        ldap.LdapSyncUser = syncUser ?? "";
        ldap.LdapSyncPassword = syncUser is null ? "" : syncPassword ?? s.Secrets["LDAP_SEARCH_PASSWORD"];
        ldap.CaCertificatePath = ca is null ? "" : Path.Combine(Directory_!, "ldap-certs", ca);
        ldap.TimeoutSeconds = 10;
        configure?.Invoke(ldap);
        return new NovellLdapAuthenticator(ldap.ToConnectionSettings(), logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<NovellLdapAuthenticator>.Instance);
    }

    private static string Ldaps(Setup s, string host = "127.0.0.1") => $"ldaps://{host}:{s.Ports["LDAPS_PORT"]}/dc=example,dc=test";
    private static string StartTls(Setup s, string host = "127.0.0.1") => $"ldap://{host}:{s.Ports["LDAP_PORT"]}/dc=example,dc=test";

    [LdapFact]
    public async Task LDAPSとStartTLSで正しいパスワードは認証できる()
    {
        var s = Load();
        foreach (var root in new[] { Ldaps(s), StartTls(s) })
        {
            var ldap = Create(s, root);
            Assert.Equal(LdapOutcome.Authenticated, await ldap.AuthenticateAsync("ldapuser1", s.Secrets["LDAP_USER_PASSWORD"], default));
            Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("ldapuser1", s.Secrets["LDAP_USER_PASSWORD"] + "x", default));
            Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("nobody", s.Secrets["LDAP_USER_PASSWORD"], default));
            // 他の利用者のパスワードでは通らない。
            Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("ldapuser1", s.Secrets["LDAP_USER2_PASSWORD"], default));
        }
    }

    [LdapFact]
    public async Task 空のパスワードは検証せず失敗にする()
    {
        var s = Load();
        var ldap = Create(s, Ldaps(s));
        Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("ldapuser1", "", default));
        Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("", "x", default));
    }

    [LdapFact]
    public async Task フィルターの特殊文字はエスケープされ別の利用者や複数一致にならない()
    {
        var s = Load();
        var ldap = Create(s, Ldaps(s));
        var password = s.Secrets["LDAP_USER2_PASSWORD"];
        // ワイルドカードで ldapuser2・ldapuser22 に一致させようとしても、リテラルとして扱われ失敗する。
        foreach (var input in new[] { "ldapuser2*", "ldapuser*", "*", "ldapuser2)(uid=*", "ldapuser1)(|(uid=ldapuser2", "ldapuser2\\2a", "ldapuser2\0" })
        {
            Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync(input, password, default));
        }

        // 実在の ID は、前方一致の候補（ldapuser22）があっても一意に決まる。
        Assert.Equal(LdapOutcome.Authenticated, await ldap.AuthenticateAsync("ldapuser2", password, default));
        // バックスラッシュを含む実在の ID は、エスケープによって正しく検索できる。
        Assert.Equal(LdapOutcome.Authenticated, await ldap.AuthenticateAsync("dom\\ldapuser3", s.Secrets["LDAP_USER3_PASSWORD"], default));
    }

    [LdapFact]
    public async Task 検索が複数に一致するときは認証しない()
    {
        var s = Load();
        // 管理者が書く検索パターン（{loginId} は入力のエスケープ済みの値）。前方一致のパターンで 2 件に一致させる。
        var ldap = Create(s, Ldaps(s), configure: o => o.LdapSearchPattern = "(uid={loginId}*)");
        Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("ldapuser2", s.Secrets["LDAP_USER2_PASSWORD"], default));
        Assert.Equal(LdapOutcome.Authenticated, await ldap.AuthenticateAsync("ldapuser22", s.Secrets["LDAP_USER2_PASSWORD"], default));
        // パターンの中の入力は、パターンでもエスケープされる（* を入れても前方一致の対象を広げられない）。
        Assert.Equal(LdapOutcome.Failed, await ldap.AuthenticateAsync("ldapuser*", s.Secrets["LDAP_USER2_PASSWORD"], default));
    }

    [LdapFact]
    public async Task 証明書の検証に失敗すると接続せず検証できない扱いにする()
    {
        var s = Load();
        var password = s.Secrets["LDAP_USER_PASSWORD"];
        // ホスト名の不一致は、Linux のコンテナ（別名 vv216-ldap-alt）の通し確認で確かめる（この環境の localhost は IPv6 が先に解決され、Docker の IPv4 だけの公開に届かないため）。
        // 信頼されない CA。
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, Ldaps(s), ca: "other-ca.crt").AuthenticateAsync("ldapuser1", password, default));
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, StartTls(s), ca: "other-ca.crt").AuthenticateAsync("ldapuser1", password, default));
        // CA を指定しない（システムの信頼には試験用の CA がない）。
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, Ldaps(s), ca: null).AuthenticateAsync("ldapuser1", password, default));
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, StartTls(s), ca: null).AuthenticateAsync("ldapuser1", password, default));
    }

    [LdapFact]
    public async Task 検索用アカウントの誤りと停止と匿名の検索は認証を通さない()
    {
        var s = Load();
        var password = s.Secrets["LDAP_USER_PASSWORD"];
        // 検索用アカウントの誤り。
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, Ldaps(s), syncPassword: "wrong-password").AuthenticateAsync("ldapuser1", password, default));
        // 匿名（この OpenLDAP は匿名には基点が見えず、検索が失敗する。設定の誤りとして、検証できない扱い）。
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, Ldaps(s), syncUser: null).AuthenticateAsync("ldapuser1", password, default));
        // 停止中（接続できないポート）。
        var closed = $"ldaps://127.0.0.1:1/dc=example,dc=test";
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, closed).AuthenticateAsync("ldapuser1", password, default));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15));
        // 存在しない検索の基点。
        Assert.Equal(LdapOutcome.Unavailable, await Create(s, Ldaps(s).Replace("dc=test", "dc=missing")).AuthenticateAsync("ldapuser1", password, default));
    }

    [LdapFact]
    public async Task ログにパスワードとIDを残さない()
    {
        var s = Load();
        var logger = new CapturingLogger();
        var ldap = Create(s, Ldaps(s), logger: logger);
        var password = s.Secrets["LDAP_USER_PASSWORD"];
        await ldap.AuthenticateAsync("ldapuser1", password + "x", default);
        await ldap.AuthenticateAsync("ldapuser1", password, default);
        await ldap.AuthenticateAsync("ldapuser9", password, default);
        await Create(s, Ldaps(s), ca: "other-ca.crt", logger: logger).AuthenticateAsync("ldapuser1", password, default);
        await Create(s, Ldaps(s), syncPassword: "wrong-password", logger: logger).AuthenticateAsync("ldapuser1", password, default);
        var text = string.Join("\n", logger.Messages);
        Assert.NotEmpty(logger.Messages);
        Assert.DoesNotContain(password, text);
        Assert.DoesNotContain(s.Secrets["LDAP_SEARCH_PASSWORD"], text);
        Assert.DoesNotContain("wrong-password", text);
        Assert.DoesNotContain("ldapuser1", text);
        Assert.DoesNotContain("ldapuser9", text);
    }

    private sealed class CapturingLogger : ILogger<NovellLdapAuthenticator>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Add(formatter(state, exception) + (exception is null ? "" : " " + exception));
    }
}
