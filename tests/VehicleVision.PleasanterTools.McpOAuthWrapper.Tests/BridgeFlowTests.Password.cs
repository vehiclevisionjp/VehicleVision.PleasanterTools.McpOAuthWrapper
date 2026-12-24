using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.Core.Ldap;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ID／パスワードモード（規約 7 の特例 1）の試験。LDAP は差し替えた偽の実装で、実機（OpenLDAP）は _development/tests/password-mode で確かめる。
public sealed partial class BridgeFlowTests
{
    private const string GoodPassword = "correct-password";

    private static BridgeFactory PasswordFactory(string provider = "Local", FakeLdap? ldap = null, Action<BridgeOptions>? configure = null,
        CapturingLogs? logs = null, bool withApiKey = false) => new(configure: o =>
        {
            o.LoginModes = withApiKey ? ["ApiKey", "Password"] : ["Password"];
            o.PasswordLogin.Provider = provider;
            if (provider != "Local")
            {
                o.PasswordLogin.Ldap.LdapSearchRoot = "ldaps://ldap.test/dc=example,dc=com";
            }

            configure?.Invoke(o);
        }, configureServices: s =>
        {
            if (ldap is not null)
            {
                s.RemoveAll<ILdapAuthenticator>();
                s.AddSingleton<ILdapAuthenticator>(ldap);
            }

            if (logs is not null)
            {
                s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
            }
        });

    private static async Task<string> PasswordPostAsync(HttpClient browser, string loginId, string? password, string? page = null)
    {
        var url = AuthorizationUrl();
        page ??= await PageAsync(browser, url);
        var form = new Dictionary<string, string> { ["decision"] = "login", ["loginId"] = loginId };
        if (password is not null)
        {
            form["password"] = password;
        }

        using var response = await PostAsync(browser, url, page, form);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // Razor は日本語を文字参照にするため、復号してから比べる。
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    private static string Msg(string text) => text;

    [Fact]
    public async Task パスワードだけのモードではIDとパスワードの入力を出しAPIキーのログインを受け付けない()
    {
        using var factory = PasswordFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.Contains("name=\"loginId\"", page);
        Assert.Contains("name=\"password\"", page);
        Assert.Contains("autocomplete=\"current-password\"", page);
        Assert.DoesNotContain("name=\"apiKey\"", page);
        using var post = await browser.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "login", ["apiKey"] = "original-key", ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
    }

    [Fact]
    public async Task パスワードを有効にしなければパスワードのログインは存在しない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.DoesNotContain("name=\"password\"", page);
        using var post = await browser.PostAsync("/account/password", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "login", ["loginId"] = "alice", ["password"] = GoodPassword, ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
    }

    [Fact]
    public async Task ローカルの照合から同意トークンMCPまで通りパスワードとハッシュをどこにも残さない()
    {
        var logs = new CapturingLogs();
        using var factory = PasswordFactory(logs: logs);
        using var browser = factory.Browser();
        // 大文字小文字を区別しない ID でも通る。
        var consent = await PasswordPostAsync(browser, "ALICE", GoodPassword);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.Contains("alice", consent);
        var hash = PasswordLoginService.Hash(GoodPassword);
        Assert.DoesNotContain(GoodPassword, consent);
        Assert.DoesNotContain(hash, consent);
        Assert.DoesNotContain("original-key", consent);
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var payload = await token.Content.ReadAsStringAsync();
        Assert.DoesNotContain(GoodPassword, payload);
        Assert.DoesNotContain(hash, payload);
        var access = System.Text.Json.JsonDocument.Parse(payload).RootElement.GetProperty("access_token").GetString()!;
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        // ログと OAuth の状態（SQLite）にパスワード・ハッシュ・ID の詳細が残らない。
        var logText = string.Join("\n", logs.Messages);
        Assert.DoesNotContain(GoodPassword, logText);
        Assert.DoesNotContain(hash, logText);
        Assert.DoesNotContain("ALICE", logText);
        Assert.Contains("パスワードログインを確認しました", logText);
        // KVS モードでは state ディレクトリを作らないので、ある場合（SQLite・鍵）だけ調べる。
        var stateDirectory = Path.Combine(factory.Root, "state");
        var stateFiles = Directory.Exists(stateDirectory)
            ? Directory.GetFiles(stateDirectory, "*", SearchOption.AllDirectories)
            : [];
        foreach (var file in stateFiles)
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            var content = Encoding.UTF8.GetString(bytes);
            Assert.DoesNotContain(GoodPassword, content);
            Assert.DoesNotContain(hash, content);
        }
    }

    [Theory]
    [InlineData("alice", "wrong-password")]
    [InlineData("nobody", "correct-password")]
    [InlineData("alice", "")]
    [InlineData("alice", null)]
    [InlineData("al ice", "correct-password")]
    [InlineData("alice*", "correct-password")]
    [InlineData("alice)(x", "correct-password")]
    public async Task 誤りや存在しないIDや空のパスワードや許可文字外は同じメッセージで拒否する(string loginId, string? password)
    {
        using var factory = PasswordFactory();
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, loginId, password);
        Assert.Contains(Msg("ログインできません。ID とパスワードを確認し"), page);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2000-01-01 00:00:00")]
    [InlineData("UserSettings", "{\"DisableApi\":true}")]
    [InlineData("UserSettings", "not json")]
    public async Task 無効やロックや利用期限やAPI禁止の利用者は正しいパスワードでも同じメッセージで拒否する(string column, string value)
    {
        using var factory = PasswordFactory();
        factory.ChangeUser(column, value);
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains(Msg("ログインできません。ID とパスワードを確認し"), page);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Fact]
    public async Task Passwordが空の行は空のパスワードや空のハッシュでも照合の対象にしない()
    {
        using var factory = PasswordFactory();
        factory.ChangeUser("Password", "");
        using var browser = factory.Browser();
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "alice", GoodPassword));
        // 空のパスワード文字列のハッシュと一致させようとしても通らない。
        factory.ChangeUser("Password", PasswordLoginService.Hash(""));
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "alice", ""));
    }

    [Fact]
    public async Task パスワード期限切れは認証できたときだけ変更の案内を出し同意へ進めない()
    {
        using var factory = PasswordFactory();
        factory.ChangeUser("PasswordExpirationTime", "2000-01-01 00:00:00");
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains(Msg("パスワードの有効期限が切れています"), page);
        Assert.DoesNotContain("name=\"ticket\"", page);
        // 誤ったパスワードでは、期限切れかどうかを教えない。
        Assert.DoesNotContain("有効期限", await PasswordPostAsync(browser, "alice", "wrong"));
    }

    [Fact]
    public async Task APIキーが未発行ならログイン後に案内して同意へ進めない()
    {
        using var factory = PasswordFactory();
        factory.ChangeUser("ApiKey", "");
        using var browser = factory.Browser();
        var page = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains("API キーが未発行です", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Fact]
    public async Task 試行制限はIDと接続元の組と接続元全体とIDごとで効き存在しないIDも同じ扱いにする()
    {
        using var factory = PasswordFactory(configure: o => { o.PasswordLogin.MaxAttemptsPerLoginIdAndIp = 3; o.PasswordLogin.MaxAttemptsPerIp = 8; o.PasswordLogin.MaxAttemptsPerLoginId = 4; });
        using var browser = factory.Browser();
        for (var i = 0; i < 3; i++)
        {
            Assert.Contains(Msg("ログインできません"), await PasswordPostAsync(browser, "alice", "bad" + i));
        }

        // 同じ ID・同じ接続元は上限。正しいパスワードでも拒否される。
        var limited = await PasswordPostAsync(browser, "alice", GoodPassword);
        Assert.Contains(Msg("試行回数が上限"), limited);
        Assert.DoesNotContain("name=\"ticket\"", limited);
        // ほかの ID は影響を受けない。
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "bob", GoodPassword));
        // 存在しない ID も同じ上限で数える。
        for (var i = 0; i < 3; i++)
        {
            await PasswordPostAsync(browser, "ghost", "bad");
        }

        Assert.Contains(Msg("試行回数が上限"), await PasswordPostAsync(browser, "ghost", "bad"));
    }

    [Fact]
    public async Task 接続元ごとの上限はIDを変えても超えられない()
    {
        using var factory = PasswordFactory(configure: o => o.PasswordLogin.MaxAttemptsPerIp = 4);
        using var browser = factory.Browser();
        for (var i = 0; i < 4; i++)
        {
            await PasswordPostAsync(browser, "user" + i, "bad");
        }

        Assert.Contains(Msg("試行回数が上限"), await PasswordPostAsync(browser, "alice", GoodPassword));
    }

    [Fact]
    public async Task 成功は試行の1回分だけを戻し過去の失敗は残す()
    {
        using var factory = PasswordFactory(configure: o => o.PasswordLogin.MaxAttemptsPerLoginIdAndIp = 3);
        using var browser = factory.Browser();
        await PasswordPostAsync(browser, "alice", "bad1");
        await PasswordPostAsync(browser, "alice", "bad2");
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "alice", GoodPassword));
        // 失敗 2 回が残り、あと 1 回で上限（成功の 1 回分は戻っている）。
        await PasswordPostAsync(browser, "alice", "bad3");
        Assert.Contains(Msg("試行回数が上限"), await PasswordPostAsync(browser, "alice", GoodPassword));
    }

    [Fact]
    public async Task OAuthのエンドポイントへ送られたパスワードは処理せず拒否する()
    {
        using var factory = PasswordFactory();
        using var browser = factory.Browser();
        using var token = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "password", ["client_id"] = "test-client", ["username"] = "alice", ["password"] = GoodPassword }));
        Assert.Equal(HttpStatusCode.BadRequest, token.StatusCode);
        Assert.DoesNotContain(GoodPassword, await token.Content.ReadAsStringAsync());
        using var authorize = await browser.GetAsync(AuthorizationUrl() + "&password=" + GoodPassword);
        Assert.Equal(HttpStatusCode.BadRequest, authorize.StatusCode);
        using var revoke = await browser.PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["client_id"] = "test-client", ["token"] = "x", ["password"] = GoodPassword }));
        Assert.Equal(HttpStatusCode.BadRequest, revoke.StatusCode);
    }

    [Fact]
    public async Task APIキーと併用すると両方の入力が並ぶ()
    {
        using var factory = PasswordFactory(withApiKey: true);
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.Contains("name=\"password\"", page);
        Assert.Contains("name=\"apiKey\"", page);
    }

    [Fact]
    public async Task LDAPだけではLDAPの成功とUsersの行の両方が要りローカルのパスワードへ進まない()
    {
        var ldap = new FakeLdap { Outcome = LdapOutcome.Authenticated };
        using var factory = PasswordFactory("LDAP", ldap);
        using var browser = factory.Browser();
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "alice", "any-ldap-password"));
        Assert.Equal(("alice", "any-ldap-password"), ldap.Last);
        // Users に行がない LDAP 利用者は拒否する（ラッパーは Users を作らない）。
        var missing = await PasswordPostAsync(browser, "newcomer", "pw");
        Assert.Contains(Msg("ログインできません。ID とパスワードを確認し"), missing);
        // LDAP が通っても無効な利用者は通さない。
        factory.ChangeUser("Disabled", "1", 3);
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "bob", "pw"));
        // LDAP が失敗したら、ローカルのパスワードが正しくても拒否する。
        ldap.Outcome = LdapOutcome.Failed;
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "alice", GoodPassword));
        ldap.Outcome = LdapOutcome.Unavailable;
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "alice", GoodPassword));
    }

    [Fact]
    public async Task LDAPとローカルはLDAPを先に試し接続できない場合を含め失敗したらローカルへ進む()
    {
        var ldap = new FakeLdap { Outcome = LdapOutcome.Authenticated };
        using var factory = PasswordFactory("LDAP+Local", ldap);
        using var browser = factory.Browser();
        // LDAP が通れば、ローカルのパスワードは試さない（任意のパスワードで通る）。
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "alice", "ldap-only-password"));
        // LDAP が失敗しても、ローカルのパスワードが正しければ通る（本体に合わせる）。
        ldap.Outcome = LdapOutcome.Failed;
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "alice", GoodPassword));
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "alice", "wrong"));
        // LDAP に接続できないときも同じ。
        ldap.Outcome = LdapOutcome.Unavailable;
        Assert.Contains("name=\"ticket\"", await PasswordPostAsync(browser, "bob", GoodPassword));
        // LDAP が作る行（Password が空）は、LDAP が使えないときに入れない。
        factory.ChangeUser("Password", "", 3);
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "bob", GoodPassword));
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "bob", "x"));
    }

    [Fact]
    public async Task LDAPだけのときはPassword列を読まない()
    {
        using var factory = PasswordFactory("LDAP", new FakeLdap());
        using var scope = factory.Services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IPleasanterCredentialStore>();
        var ldapOnly = await store.FindByLoginIdAsync(1, "alice", readPassword: false, CancellationToken.None);
        Assert.NotNull(ldapOnly);
        Assert.Equal("", ldapOnly!.PasswordHash);
        var local = await store.FindByLoginIdAsync(1, "Alice", readPassword: true, CancellationToken.None);
        Assert.Equal(PasswordLoginService.Hash(GoodPassword), local!.PasswordHash);
        // ToString に機微な値を出さない。
        Assert.DoesNotContain(local.PasswordHash, local.ToString());
    }

    [Fact]
    public async Task 大文字小文字だけが違う行が複数あれば曖昧として拒否する()
    {
        using var factory = PasswordFactory();
        using (var connection = factory.UsersConnection())
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "INSERT INTO Users VALUES (1, 9, 'Alice', @hash, 'k', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0)";
            command.Parameters.AddWithValue("@hash", PasswordLoginService.Hash(GoodPassword));
            command.ExecuteNonQuery();
        }

        using var browser = factory.Browser();
        Assert.DoesNotContain("name=\"ticket\"", await PasswordPostAsync(browser, "alice", GoodPassword));
    }

    [Fact]
    public async Task サブパス構成でもパスワードのフォームの送信先と戻り先にサブパスが付き同意まで通る()
    {
        using var factory = new BridgeFactory(issuer: SubIssuer, dynamicRegistration: true, configure: o =>
        {
            o.AllowIssuerSubPath = true;
            o.LoginModes = ["Password"];
        });
        using var browser = factory.Browser();
        var page = await PageAsync(browser, SubAuthorizationUrl());
        var action = WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(page, "<form[^>]*action=\"([^\"]*account/password[^\"]*)\"").Groups[1].Value);
        Assert.StartsWith(Sub + "/account/password?culture=", action);
        Assert.Contains("/wrapper/account/assets/", page);
        using var post = await browser.PostAsync(action, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["decision"] = "login", ["loginId"] = "alice", ["password"] = GoodPassword, ["requestTicket"] = Hidden(page, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
        }));
        var consent = await post.Content.ReadAsStringAsync();
        Assert.Contains("name=\"ticket\"", consent);
        Assert.Contains("action=\"" + Sub + "/account/consent", consent);
    }

    [Fact]
    public void 本体と同じ方式のハッシュと既知の値が一致する()
    {
        // SHA-512（UTF-8、16 進小文字）。"abc" の既知の値（FIPS 180-4 の例）。
        Assert.StartsWith("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a", PasswordLoginService.Hash("abc"));
        Assert.Equal(128, PasswordLoginService.Hash("パスワード").Length);
    }

    [Theory]
    [InlineData("taro", "taro")]
    [InlineData("a*b", "a\\2ab")]
    [InlineData("a(b)c", "a\\28b\\29c")]
    [InlineData("a\\b", "a\\5cb")]
    [InlineData("a\0b", "a\\00b")]
    [InlineData("*)(uid=*", "\\2a\\29\\28uid=\\2a")]
    public void LDAPの検索フィルターの値はRFC4515でエスケープする(string input, string expected)
        => Assert.Equal(expected, LdapFilter.Escape(input));

    [Fact]
    public void 検索パターンは入力をエスケープして置換し既定は属性との一致にする()
    {
        var options = new PasswordLdapOptions { LdapSearchProperty = "uid", LdapSearchRoot = "ldaps://h/dc=x" };
        Assert.Equal("(uid=a\\2ab)", LdapFilter.Build(options.ToConnectionSettings(), "a*b"));
        options.LdapSearchPattern = "(|(sAMAccountName={loginId})(userPrincipalName={loginId}))";
        Assert.Equal("(|(sAMAccountName=x\\29)(userPrincipalName=x\\29))", LdapFilter.Build(options.ToConnectionSettings(), "x)"));
    }

    [Theory]
    [InlineData("ldaps://ldap.example.com/dc=example,dc=com", "ldap.example.com", 636, true, "dc=example,dc=com")]
    [InlineData("LDAP://ldap.example.com:3389/dc=example,dc=com", "ldap.example.com", 3389, false, "dc=example,dc=com")]
    [InlineData("ldap://10.0.0.1/ou=a%20b,dc=x", "10.0.0.1", 389, false, "ou=a b,dc=x")]
    public void LdapSearchRootを分解しldapsは最初からTLSldapはStartTLSにする(string root, string host, int port, bool implicitTls, string dn)
        => Assert.Equal(new LdapSearchRoot(host, port, implicitTls ? LdapTransportSecurity.Ldaps : LdapTransportSecurity.StartTls, dn), LdapSearchRoot.TryParse(root));

    [Theory]
    [InlineData("http://h/dc=x")]
    [InlineData("h/dc=x")]
    [InlineData("")]
    [InlineData("ldaps://u:p@h/dc=x")]
    public void LdapSearchRootの不正な形は解釈しない(string root) => Assert.Null(LdapSearchRoot.TryParse(root));

    [Fact]
    public void 証明書の検証はホスト名の不一致と欠落を信頼の起点を足しても許さない()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=ldap.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        var roots = new X509Certificate2Collection(certificate);
        Assert.True(LdapCertificateValidation.Validate(certificate, null, SslPolicyErrors.None, null));
        Assert.False(LdapCertificateValidation.Validate(certificate, null, SslPolicyErrors.RemoteCertificateNameMismatch, roots));
        Assert.False(LdapCertificateValidation.Validate(certificate, null, SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors, roots));
        Assert.False(LdapCertificateValidation.Validate(null, null, SslPolicyErrors.RemoteCertificateNotAvailable, roots));
        // 信頼の起点がなければ、チェーンの誤りは許さない。
        Assert.False(LdapCertificateValidation.Validate(certificate, null, SslPolicyErrors.RemoteCertificateChainErrors, null));
        // 私的な CA（ここでは自己署名の自分自身）を起点に指定すれば、チェーンの誤りだけは許す。
        Assert.True(LdapCertificateValidation.Validate(certificate, null, SslPolicyErrors.RemoteCertificateChainErrors, roots));
    }

    [Theory]
    [InlineData("{\"DisableApi\":true}", true)]
    [InlineData("{\"disableApi\":true}", true)]
    [InlineData("{\"DisableApi\":false}", false)]
    [InlineData("{}", false)]
    [InlineData("", false)]
    [InlineData("[]", true)]
    [InlineData("broken", true)]
    public void 利用者のAPI禁止はUserSettingsのJSONで判定し読めなければ禁止とする(string json, bool disabled)
        => Assert.Equal(disabled, PasswordCredential.IsApiDisabled(json));

    [Fact]
    public void 設定の検証はプロバイダーとLDAPの設定の不足を起動時に拒否する()
    {
        new PasswordLoginOptions { Provider = "Local" }.Validate();
        Assert.Throws<InvalidOperationException>(new PasswordLoginOptions { Provider = "LDAP" }.Validate);
        Assert.Throws<InvalidOperationException>(new PasswordLoginOptions { Provider = "Kerberos" }.Validate);
    }

    [Theory]
    [InlineData("^.*$")]
    [InlineData("[a-z]+")]
    [InlineData("^[a-z*]+$")]
    [InlineData("^[\\s\\S]*$")]
    public void ログインIDの許可文字の指定が緩すぎれば拒否する(string pattern)
        => Assert.Throws<InvalidOperationException>(new PasswordLoginOptions { LoginIdPattern = pattern }.Validate);

    [Fact]
    public void 起動時の検査の制限時間は実行時の照合と別で長い()
    {
        var options = new PasswordLoginOptions();
        Assert.Equal(PasswordLoginOptions.RuntimeMatchTimeout, options.LoginIdRegex.MatchTimeout);
        Assert.Equal(PasswordLoginOptions.StartupMatchTimeout, options.CreateStartupLoginIdRegex().MatchTimeout);
        Assert.Equal(TimeSpan.FromMilliseconds(50), PasswordLoginOptions.RuntimeMatchTimeout);
        Assert.True(PasswordLoginOptions.StartupMatchTimeout >= TimeSpan.FromSeconds(1));
        Assert.Same(options.LoginIdRegex, options.LoginIdRegex);
    }

    [Fact]
    public void 実行時の照合が時間切れになったら例外を漏らさず拒否する()
    {
        // 破局的なバックトラックのパターンは、起動時の検査の入力（どれも a の直後が ! 以外）では一致せず通る。
        var login = new PasswordLoginOptions { LoginIdPattern = "^(a+)+$" };
        login.Validate();
        var service = new PasswordLoginService(new BridgeOptions { PasswordLogin = login }, null!, null!, null);
        Assert.True(service.IsAcceptableInput("aaaa", "x"));
        Assert.False(service.IsAcceptableInput(new string('a', 40) + "!", "x"));
    }

    [Fact]
    public void LDAPの検索用アカウントはパスワードなしでは設定できない()
    {
        var ldap = new PasswordLdapOptions { LdapSearchRoot = "ldaps://h/dc=x", LdapSyncUser = "cn=svc,dc=x" };
        Assert.Throws<InvalidOperationException>(ldap.Validate);
        ldap.LdapSyncPassword = "secret";
        ldap.Validate();
        ldap.LdapSearchRoot = "ldaps://h";
        Assert.Throws<InvalidOperationException>(ldap.Validate);
    }

    private sealed class FakeLdap : ILdapAuthenticator
    {
        public LdapOutcome Outcome { get; set; } = LdapOutcome.Failed;
        public (string LoginId, string Password)? Last { get; private set; }
        public Task<LdapOutcome> AuthenticateAsync(string loginId, string password, CancellationToken cancellationToken)
        {
            Last = (loginId, password);
            return Task.FromResult(Outcome);
        }
    }

    private sealed class CapturingLogs : ILoggerProvider
    {
        public System.Collections.Concurrent.ConcurrentBag<string> Messages { get; } = [];
        public System.Collections.Concurrent.ConcurrentBag<(string Category, LogLevel Level)> Levels { get; } = [];
        public ILogger CreateLogger(string categoryName) => new Capture(this, categoryName);
        public void Dispose()
        {
        }

        private sealed class Capture(CapturingLogs owner, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                owner.Levels.Add((category, logLevel));
                owner.Messages.Add(formatter(state, exception) + (exception is null ? "" : " " + exception));
            }
        }
    }
}
