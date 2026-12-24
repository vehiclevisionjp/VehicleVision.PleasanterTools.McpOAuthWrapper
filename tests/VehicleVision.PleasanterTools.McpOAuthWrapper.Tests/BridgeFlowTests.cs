using VehicleVision.PleasanterTools.Core.Security;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge.Kvs;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

public sealed partial class BridgeFlowTests
{
    [KvsFact]
    public async Task Kvsの別インスタンスと再起動後もトークンを使え失効を共有する()
    {
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        Tokens tokens;
        using (var first = new BridgeFactory(kvsPrefix: prefix))
        using (var browser = first.Browser())
        {
            tokens = await AuthorizeAsync(browser);
        }

        using var second = new BridgeFactory(kvsPrefix: prefix);
        using var secondBrowser = second.Browser();
        Assert.Equal(HttpStatusCode.OK, (await secondBrowser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
        var refresh = await secondBrowser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = tokens.RefreshToken }));
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        using var third = new BridgeFactory(kvsPrefix: prefix);
        using var thirdBrowser = third.Browser();
        await thirdBrowser.PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["client_id"] = "test-client", ["token"] = tokens.AccessToken }));
        Assert.Equal(HttpStatusCode.Unauthorized, (await secondBrowser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
    }

    [KvsFact]
    public async Task Kvsの同意は同時に一度だけ消費できログイン試行も共有する()
    {
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        using var first = new BridgeFactory(kvsPrefix: prefix); using var a = first.Browser();
        using var second = new BridgeFactory(kvsPrefix: prefix); using var b = second.Browser();
        var left = first.Services.GetRequiredService<IBridgeState>(); var right = second.Services.GetRequiredService<IBridgeState>();
        await left.CreateConsentAsync("race", CancellationToken.None);
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => (i % 2 == 0 ? left : right).ConsumeConsentAsync("race", CancellationToken.None)));
        Assert.Equal(1, results.Count(x => x));
        var attempts = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => (i % 2 == 0 ? left : right).TryAcquireAsync("attempt", 5, TimeSpan.FromMinutes(15)).AsTask()));
        Assert.Equal(5, attempts.Count(x => x));
        // 成功した試行を戻しても、過去の失敗は残る。
        for (var i = 0; i < 5; i++)
        {
            Assert.True(await left.TryAcquireAsync("release", 5, TimeSpan.FromMinutes(15)));
        }

        await right.ReleaseAsync("release", CancellationToken.None);
        Assert.True(await left.TryAcquireAsync("release", 5, TimeSpan.FromMinutes(15)));
        Assert.False(await right.TryAcquireAsync("release", 5, TimeSpan.FromMinutes(15)));
    }

    [KvsFact]
    public async Task Kvsの認可コードを別インスタンスで同時交換しても二重発行しない()
    {
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        using var first = new BridgeFactory(kvsPrefix: prefix); using var a = first.Browser();
        using var second = new BridgeFactory(kvsPrefix: prefix); using var b = second.Browser();
        var code = await GetCodeAsync(a);
        var responses = await Task.WhenAll(ExchangeAsync(a, code, Verifier), ExchangeAsync(b, code, Verifier));
        // 再利用検出で認可全体が失効すると、先に処理した交換も拒否され得る（RFC 6749 §4.1.2）。
        Assert.InRange(responses.Count(x => x.StatusCode == HttpStatusCode.OK), 0, 1);
        Assert.All(responses, response => Assert.True(response.StatusCode is HttpStatusCode.OK or HttpStatusCode.BadRequest));
        foreach (var response in responses.Where(x => x.StatusCode == HttpStatusCode.BadRequest))
        {
            var failure = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.Equal("invalid_grant", failure.RootElement.GetProperty("error").GetString());
            Assert.False(failure.RootElement.TryGetProperty("access_token", out _));
        }
    }

    [KvsFact]
    public async Task Kvsは古い版の更新と失効済みトークンの復活を拒否し期限切れを整理する()
    {
        using var factory = new BridgeFactory(); using var browser = factory.Browser();
        var backend = factory.Services.GetRequiredService<KvsBackend>();
        var token = new KvsToken();
        KvsBackend.Set(token, "Status", "valid"); KvsBackend.Set(token, "ReferenceId", "prune-reference");
        KvsBackend.Set(token, "CreationDate", DateTimeOffset.UtcNow.AddDays(-2));
        KvsBackend.Set(token, "ExpirationDate", DateTimeOffset.UtcNow.AddDays(-1));
        await backend.SaveAsync(token, true, CancellationToken.None);
        var old = await backend.ReadAsync<KvsToken>(token.Id, CancellationToken.None);
        KvsBackend.Set(token, "Status", "revoked"); await backend.SaveAsync(token, false, CancellationToken.None);
        await Assert.ThrowsAsync<OpenIddict.Abstractions.OpenIddictExceptions.ConcurrencyException>(() => backend.SaveAsync(old!, false, CancellationToken.None));
        var latest = await backend.ReadAsync<KvsToken>(token.Id, CancellationToken.None);
        KvsBackend.Set(latest!, "Status", "valid");
        await Assert.ThrowsAsync<OpenIddict.Abstractions.OpenIddictExceptions.ConcurrencyException>(() => backend.SaveAsync(latest!, false, CancellationToken.None));
        Assert.Equal(1, await new KvsTokenStore(backend).PruneAsync(DateTimeOffset.UtcNow.AddDays(-1), CancellationToken.None));
        Assert.Null(await backend.IndexedAsync<KvsToken>("prune-reference", CancellationToken.None));

        var code = new KvsToken();
        KvsBackend.Set(code, "Type", "urn:openiddict:params:oauth:token-type:authorization_code");
        KvsBackend.Set(code, "Status", "valid");
        await backend.SaveAsync(code, true, CancellationToken.None);
        var left = await backend.ReadAsync<KvsToken>(code.Id, CancellationToken.None);
        var right = await backend.ReadAsync<KvsToken>(code.Id, CancellationToken.None);
        async Task<bool> Redeem(KvsToken item)
        {
            KvsBackend.Set(item, "Status", "redeemed");
            try { await backend.SaveAsync(item, false, CancellationToken.None); return true; }
            catch (OpenIddict.Abstractions.OpenIddictExceptions.ConcurrencyException) { return false; }
        }
        Assert.Equal(1, (await Task.WhenAll(Redeem(left!), Redeem(right!))).Count(x => x));
        // 最新版を読み直しても、同じコードの再消費は許可しない。
        Assert.False(await Redeem((await backend.ReadAsync<KvsToken>(code.Id, CancellationToken.None))!));
    }
    [KvsFact]
    public async Task Kvsのクライアント識別子は重複せず削除は関連する認可とトークンを原子的に消す()
    {
        using var factory=new BridgeFactory();using var browser=factory.Browser();
        var backend=factory.Services.GetRequiredService<KvsBackend>();
        var app=new KvsApplication();KvsBackend.Set(app,"ClientId","cascade-client");
        await backend.SaveAsync(app,true,CancellationToken.None);
        var duplicate=new KvsApplication();KvsBackend.Set(duplicate,"ClientId","cascade-client");
        await Assert.ThrowsAsync<OpenIddict.Abstractions.OpenIddictExceptions.ConcurrencyException>(()=>backend.SaveAsync(duplicate,true,CancellationToken.None));
        var auth=new KvsAuthorization();KvsBackend.Set(auth,"ApplicationId",app.Id);
        await backend.SaveAsync(auth,true,CancellationToken.None);
        var token=new KvsToken();KvsBackend.Set(token,"ApplicationId",app.Id);KvsBackend.Set(token,"AuthorizationId",auth.Id);KvsBackend.Set(token,"ReferenceId","cascade-reference");
        await backend.SaveAsync(token,true,CancellationToken.None);
        await backend.DeleteAsync(app,CancellationToken.None);
        Assert.Null(await backend.IndexedAsync<KvsApplication>("cascade-client",CancellationToken.None));
        Assert.Null(await backend.ReadAsync<KvsAuthorization>(auth.Id,CancellationToken.None));
        Assert.Null(await backend.IndexedAsync<KvsToken>("cascade-reference",CancellationToken.None));
        Assert.Null(await backend.ReadAsync<KvsToken>(token.Id,CancellationToken.None));
    }
    private sealed class KvsFactAttribute : FactAttribute
    {
        public KvsFactAttribute()
        {
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("MCP_TEST_KVS_CONNECTION")))
            {
                Skip = "KVS 実機試験の接続先が未設定です。";
            }
        }
    }
    [Fact]
    public async Task 証明書を入れ替えても旧世代を指定すれば発行済みトークンと状態を使い新しい署名は現行で行う()
    {
        var root = Path.Combine(Path.GetTempPath(), "mcp-bridge-test-" + Guid.NewGuid().ToString("N"));
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        var oldPfx = NewPfx("CN=old", 2);
        var newPfx = NewPfx("CN=new", 30);
        Tokens tokens;
        using (var first = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o => UseCertificates(o, oldPfx, oldPfx)))
        using (var browser = first.Browser())
        {
            tokens = await AuthorizeAsync(browser);
        }

        // 現行を新世代へ、旧世代を旧枠へ移した再起動。
        using (var rotated = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o =>
        {
            UseCertificates(o, newPfx, newPfx);
            o.PreviousSigningCertificateBase64 = oldPfx;
            o.PreviousEncryptionCertificateBase64 = oldPfx;
        }))
        using (var browser = rotated.Browser())
        {
            Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode);
            var refresh = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = tokens.RefreshToken }));
            Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
            var options = rotated.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<OpenIddict.Server.OpenIddictServerOptions>>().CurrentValue;
            Assert.Equal(2, options.SigningCredentials.Count);
            Assert.Equal(2, options.EncryptionCredentials.Count);
            Assert.Equal(Thumbprint(newPfx), Assert.IsType<Microsoft.IdentityModel.Tokens.X509SecurityKey>(options.SigningCredentials[0].Key).Certificate.Thumbprint);
            Assert.Equal(Thumbprint(newPfx), Assert.IsType<Microsoft.IdentityModel.Tokens.X509SecurityKey>(options.EncryptionCredentials[0].Key).Certificate.Thumbprint);
        }

        // 旧世代を外す（旧世代の廃止後）と、旧世代で保護した状態は使えない。
        using var removed = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o => UseCertificates(o, newPfx, newPfx));
        using var removedBrowser = removed.Browser();
        var result = await Record.ExceptionAsync(async () =>
            Assert.Equal(HttpStatusCode.OK, (await removedBrowser.SendAsync(McpRequest(tokens.AccessToken))).StatusCode));
        Assert.NotNull(result);
    }

    [Fact]
    public void 旧世代の有効期限が現行以後なら新しい署名が旧世代になるため起動を拒否する()
    {
        var root = Path.Combine(Path.GetTempPath(), "mcp-bridge-test-" + Guid.NewGuid().ToString("N"));
        var current = NewPfx("CN=current", 2);
        var previous = NewPfx("CN=previous", 400);
        using var factory = new BridgeFactory(root: root, configure: o =>
        {
            UseCertificates(o, current, current);
            o.PreviousSigningCertificateBase64 = previous;
            o.PreviousEncryptionCertificateBase64 = previous;
        });
        var error = Assert.Throws<InvalidOperationException>(() => factory.Browser());
        Assert.Contains("旧世代の有効期限は現行より前", error.Message);
    }

    [Fact]
    public async Task 同意画面は検証済み戻り先へのフォーム転送だけを許可する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        using var initial = await browser.GetAsync(AuthorizationUrl());
        Assert.Equal("default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; form-action 'self' https://client.example; frame-ancestors 'none'; base-uri 'none'",
            Assert.Single(initial.Headers.GetValues("Content-Security-Policy")));
        var page = await initial.Content.ReadAsStringAsync();
        using var consent = await PostAsync(browser, AuthorizationUrl(), page,
            new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        Assert.Equal(initial.Headers.GetValues("Content-Security-Policy"), consent.Headers.GetValues("Content-Security-Policy"));
    }
    [Theory]
    [InlineData("ja", "Pleasanter への接続許可", "ログインできません")]
    [InlineData("en", "Connect to Pleasanter", "Unable to sign in")]
    [InlineData("zh", "连接 Pleasanter", "无法登录")]
    [InlineData("de", "Mit Pleasanter verbinden", "Anmeldung fehlgeschlagen")]
    [InlineData("ko", "Pleasanter 연결", "로그인할 수 없습니다")]
    [InlineData("es", "Conectar con Pleasanter", "No se puede iniciar sesión")]
    [InlineData("vi", "Kết nối với Pleasanter", "Không thể đăng nhập")]
    public async Task 七言語のログインとエラーと同意で選択言語を維持する(string culture, string title, string error)
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl() + "&culture=" + culture;
        var page = await PageAsync(browser, url);
        Assert.Contains($"lang=\"{culture}\"", page);
        Assert.Contains(title, WebUtility.HtmlDecode(page));
        var rejected = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "wrong" });
        Assert.Contains(error, WebUtility.HtmlDecode(await rejected.Content.ReadAsStringAsync()));
        var loggedIn = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        var consent = await loggedIn.Content.ReadAsStringAsync();
        Assert.Contains(title, WebUtility.HtmlDecode(consent));
        Assert.Contains("/account/consent?culture=" + culture, consent);
        Assert.DoesNotContain("original-key", consent);
    }

    [Fact]
    public async Task 信頼プロキシ未指定では転送元の既定値を保持し偽装ヘッダーを使用しない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var forwarded = factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<Microsoft.AspNetCore.Builder.ForwardedHeadersOptions>>().Value;
        Assert.True(forwarded.KnownProxies.Count + forwarded.KnownIPNetworks.Count > 0);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/.well-known/oauth-protected-resource");
        request.Headers.Add("X-Forwarded-Host", "evil.example");
        request.Headers.Add("X-Forwarded-Proto", "https");
        using var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("evil.example", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task 認証キーの再発行はアクセスと更新トークンを拒否する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        factory.ChangeUser("ApiKey", "replacement-key");
        using var request = McpRequest(tokens.AccessToken);
        Assert.True((await browser.SendAsync(request)).StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden);
        var refresh = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = tokens.RefreshToken }));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 認可コード発行後のキー再発行ではトークンを取得できない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var code = await GetCodeAsync(browser);
        factory.ChangeUser("ApiKey", "replacement-key");
        Assert.Equal(HttpStatusCode.BadRequest, (await ExchangeAsync(browser, code, Verifier)).StatusCode);
    }

    [Fact]
    public async Task 同意画面表示後のキー再発行では認可コードを発行しない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        var login = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        var consent = await login.Content.ReadAsStringAsync();
        factory.ChangeUser("ApiKey", "replacement-key");
        var approved = await PostAsync(browser, url, consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        var callback = await browser.GetAsync(approved.Headers.Location);
        Assert.DoesNotContain("code=", callback.Headers.Location?.Query ?? "");
        Assert.Contains("access_denied", callback.Headers.Location?.Query ?? "");
    }

    [Theory]
    [InlineData("original-key", "ApiKey", "", 1)]
    [InlineData("ORIGINAL-KEY", "Disabled", "0", 1)]
    [InlineData("original-key", "TenantId", "2", 1)]
    [InlineData("original-key", "ApiKey", "original-key", 2)]
    public async Task 削除と大文字小文字違いと別テナントと重複キーは認証しない(string apiKey, string column, string value, int userId)
    {
        using var factory = new BridgeFactory();
        factory.ChangeUser(column, value, userId);
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        var login = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = apiKey });
        var html = await login.Content.ReadAsStringAsync();
        Assert.DoesNotContain("name=\"ticket\"", html);
        Assert.DoesNotContain(apiKey, html);
    }

    [Fact]
    public async Task 共通用に作ったアカウントのAPIキーで入るとそのアカウント自身として中継する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser, loginId: "shared");
        using var request = McpRequest(tokens.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(request)).StatusCode);
        Assert.Equal("shared-key", Assert.Single(factory.Upstream.Keys));
    }

    [Fact]
    public async Task APIキー認証はログインパスワードやTOTP登録状態を使わない()
    {
        using var factory = new BridgeFactory();
        factory.ChangeUser("Password", "");
        factory.ChangeUser("PasswordExpirationTime", "2000-01-01 00:00:00");
        factory.ChangeUser("EnableSecretKey", "0");
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var request = McpRequest(tokens.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(request)).StatusCode);
    }

    [Theory]
    [InlineData("http://localhost", "http://localhost/pleasanter")]
    [InlineData("http://localhost/", "http://localhost/pleasanter")]
    [InlineData("http://localhost", "http://localhost/pleasanter/")]
    public async Task 接続URLの末尾スラッシュ省略でも認可とサブパスへのMCP中継が動く(string issuer, string upstream)
    {
        using var factory = new BridgeFactory(issuer: issuer, upstream: upstream);
        using var browser = factory.Browser();
        var discovery = await browser.GetFromJsonAsync<JsonElement>("/.well-known/oauth-authorization-server");
        Assert.Equal("http://localhost/", discovery.GetProperty("issuer").GetString());
        Assert.Equal("http://localhost/connect/token", discovery.GetProperty("token_endpoint").GetString());
        var tokens = await AuthorizeAsync(browser);
        using var request = McpRequest(tokens.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(request)).StatusCode);
        Assert.Single(factory.Upstream.Keys);
        // 補完対象外の redirect URI は、末尾 / を足しても一致しない。
        var changedRedirect = AuthorizationUrl().Replace(Uri.EscapeDataString(Callback), Uri.EscapeDataString(Callback + "/"));
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(changedRedirect)).StatusCode);
    }

    [Theory]
    [InlineData("http://localhost/subpath", "http://localhost/pleasanter")]
    [InlineData("http://localhost?query=1", "http://localhost/pleasanter")]
    [InlineData("http://localhost", "http://localhost/pleasanter?query=1")]
    [InlineData("http://localhost", "http://localhost/pleasanter#fragment")]
    public void 末尾補完でも不正な接続URLは起動を拒否する(string issuer, string upstream)
    {
        using var factory = new BridgeFactory(issuer: issuer, upstream: upstream);
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Fact]
    public async Task 動的登録は許可一覧のredirectだけを登録し利用者トークンは発行しない()
    {
        using var factory = new BridgeFactory(dynamicRegistration: true);
        using var browser = factory.Browser();
        var invalid = await browser.PostAsJsonAsync("/connect/register", new
        {
            client_name = "Client",
            redirect_uris = new[] { "https://evil.example/callback" },
            token_endpoint_auth_method = "none"
        });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        var valid = await browser.PostAsJsonAsync("/connect/register", new
        {
            client_name = "Client",
            redirect_uris = new[] { Callback },
            token_endpoint_auth_method = "none"
        });
        Assert.Equal(HttpStatusCode.Created, valid.StatusCode);
        var json = await valid.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrEmpty(json.GetProperty("client_id").GetString()));
        Assert.False(json.TryGetProperty("access_token", out _));
        Assert.False(valid.Headers.Contains("Set-Cookie"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.PostAsync("/mcp", new StringContent("{}"))).StatusCode);
    }

    [Fact]
    public async Task 動的登録は同じ内容なら同じクライアントを返し上限を超えると拒否する()
    {
        using var factory = new BridgeFactory(dynamicRegistration: true, maxDynamicClients: 1);
        using var browser = factory.Browser();
        async Task<HttpResponseMessage> Register(string name) => await browser.PostAsJsonAsync("/connect/register", new
        {
            client_name = name,
            redirect_uris = new[] { Callback },
            token_endpoint_auth_method = "none"
        });
        var first = await Register("Client");
        var again = await Register("Client");
        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
        Assert.Equal((await first.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("client_id").GetString(),
            (await again.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("client_id").GetString());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Register("Another")).StatusCode);
    }

    [Fact]
    public async Task ログイン成功で戻すのは1回分だけで過去の失敗は残る()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var state = factory.Services.GetRequiredService<IBridgeState>();
        for (var i = 0; i < 5; i++)
        {
            Assert.True(await state.TryAcquireAsync("release", 5, TimeSpan.FromMinutes(15)));
        }

        await state.ReleaseAsync("release", CancellationToken.None);
        Assert.True(await state.TryAcquireAsync("release", 5, TimeSpan.FromMinutes(15)));
        Assert.False(await state.TryAcquireAsync("release", 5, TimeSpan.FromMinutes(15)));
    }

    [Fact]
    public async Task 上限で拒否した試行は数えず戻した分だけ再び試せる()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var state = factory.Services.GetRequiredService<IBridgeState>();
        var window = TimeSpan.FromMinutes(15);
        Assert.True(await state.TryAcquireAsync("limit", 1, window));
        Assert.False(await state.TryAcquireAsync("limit", 1, window));
        Assert.False(await state.TryAcquireAsync("limit", 1, window));
        await state.ReleaseAsync("limit");
        // 拒否した 2 回は数えていないので、1 回分の返却で再び試せる。0 より下には戻さない。
        await state.ReleaseAsync("limit");
        Assert.True(await state.TryAcquireAsync("limit", 1, window));
        Assert.False(await state.TryAcquireAsync("limit", 1, window));
    }

    [Fact]
    public async Task SSEは上流の完了を待たず最初のイベントを届ける()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var pipe = new System.IO.Pipelines.Pipe();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        factory.Upstream.ContentOverride = new StreamContent(pipe.Reader.AsStream());
        factory.Upstream.ContentOverride.Headers.ContentType = new("text/event-stream");
        var producer = Task.Run(async () =>
        {
            await pipe.Writer.WriteAsync(Encoding.UTF8.GetBytes("data: first\n\n"));
            await release.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await pipe.Writer.WriteAsync(Encoding.UTF8.GetBytes("data: second\n\n"));
            await pipe.Writer.CompleteAsync();
        });
        try
        {
            using var request = McpRequest(tokens.AccessToken);
            using var response = await browser.SendAsync(request, HttpCompletionOption.ResponseHeadersRead)
                .WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("text/event-stream", response.Content.Headers.ContentType?.MediaType);
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync());
            Assert.Equal("data: first", await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.False(producer.IsCompleted);
            release.TrySetResult();
            Assert.Contains("data: second", await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        }
        finally { release.TrySetResult(); await producer; }
    }

    [Fact]
    public async Task OAuth認可から最新APIキーでMCPを中継しキーを保存しない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.DoesNotContain("original-key", tokens.AccessToken);
        using var request = McpRequest(tokens.AccessToken);
        request.Headers.Add("X-API-Key", "attacker-key");
        request.Headers.Add("Cookie", "should-not-forward=1");
        var response = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("original-key", factory.Upstream.Keys.Last());
        Assert.False(factory.Upstream.ReceivedAuthorization);
        Assert.False(factory.Upstream.ReceivedCookie);
        Assert.DoesNotContain("original-key", await response.Content.ReadAsStringAsync());
        factory.ChangeUser("ApiKey", "rotated-key");
        using var next = McpRequest(tokens.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.SendAsync(next)).StatusCode);
        Assert.Single(factory.Upstream.Keys);
        if (factory.IsKvs)
        {
            var backend = factory.Services.GetRequiredService<KvsBackend>();
            foreach (var collection in new[] { "KvsApplication", "KvsAuthorization", "KvsScope", "KvsToken", "keys" })
            {
                string persisted = collection == "keys" ? string.Join("", await backend.Database.ListRangeAsync(backend.Key(collection))) : string.Join("", (await backend.Database.HashGetAllAsync(backend.Key(collection))).Select(x => x.Value.ToString()));
                Assert.DoesNotContain("original-key", persisted); Assert.DoesNotContain("rotated-key", persisted);
            }
            Assert.False(File.Exists(Path.Combine(factory.Root, "state", "oauth.db")));
            Assert.False(Directory.Exists(Path.Combine(factory.Root, "state", "keys")));
            return;
        }
        using var db = new SqliteConnection($"Data Source={Path.Combine(factory.Root, "state", "oauth.db")}");
        await db.OpenAsync();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT Payload FROM OpenIddictTokens";
        using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            if (!reader.IsDBNull(0))
            {
                Assert.DoesNotContain("original-key", reader.GetString(0));
                Assert.DoesNotContain("rotated-key", reader.GetString(0));
            }
        }
    }

    [Theory]
    [InlineData("ApiKey", "")]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2000-01-01 00:00:00")]
    public async Task キー削除と利用者無効化と利用期限は次の通信に反映される(string column, string value)
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        factory.ChangeUser(column, value);
        using var request = McpRequest(tokens.AccessToken);
        var response = await browser.SendAsync(request);
        Assert.True(response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden);
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task 空のAPIキーは本体での発行を案内し認可コードを出さない()
    {
        using var factory = new BridgeFactory();
        factory.ChangeUser("ApiKey", "");
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        var response = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("API キー", WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync()));
        Assert.Null(response.Headers.Location);
    }

    [Theory]
    [InlineData("wrong-password")]
    [InlineData("correct-password")]
    [InlineData("' OR 1=1 --")]
    public async Task ログインパスワードと誤ったキーとSQLインジェクションは認証できない(string password)
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await browser.GetStringAsync(url);
        var response = await PostAsync(browser, url, page, new() { ["decision"] = "login", ["apiKey"] = password });
        var html = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("name=\"ticket\"", html);
        Assert.Contains("ログインできません", WebUtility.HtmlDecode(html));
    }

    [Fact]
    public async Task 認可フォームのCSRFと認可チケットの再利用を拒否する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var noCsrf = await browser.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["decision"] = "login", ["apiKey"] = "original-key" }));
        Assert.Equal(HttpStatusCode.BadRequest, noCsrf.StatusCode);
        var login = await browser.GetStringAsync(url);
        var consentResponse = await PostAsync(browser, url, login, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        var consent = await consentResponse.Content.ReadAsStringAsync();
        var form = new Dictionary<string, string> { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") };
        var approval = await PostAsync(browser, url, consent, form);
        var approved = await browser.GetAsync(approval.Headers.Location);
        Assert.Contains("code=", approved.Headers.Location!.Query);
        var replay = await PostAsync(browser, url, consent, form);
        var replayed = await browser.GetAsync(replay.Headers.Location);
        Assert.DoesNotContain("code=", replayed.Headers.Location?.Query ?? "");
    }

    [Theory]
    [InlineData("deny")]
    [InlineData("approve")]
    [InlineData("unknown")]
    public async Task ログイン画面の操作値を変更しても認証を省略して認可できない(string decision)
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        var response = await PostAsync(browser, url, page, new()
        {
            ["decision"] = decision,
            ["apiKey"] = "wrong"
        });
        Assert.DoesNotContain("name=\"ticket\"", await response.Content.ReadAsStringAsync());
        Assert.DoesNotContain("code=", response.Headers.Location?.Query ?? "");
    }

    [Fact]
    public async Task PKCEの誤りと認可コードの再利用を拒否する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var code = await GetCodeAsync(browser);
        var bad = await ExchangeAsync(browser, code, new string('b', 64));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        var newCode = await GetCodeAsync(browser);
        Assert.Equal(HttpStatusCode.OK, (await ExchangeAsync(browser, newCode, Verifier)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await ExchangeAsync(browser, newCode, Verifier)).StatusCode);
    }

    [Fact]
    public async Task Discoveryと未認証401と許可していないリダイレクトを確認する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var response = await browser.PostAsync("/mcp", new StringContent("{}"));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("oauth-protected-resource", response.Headers.WwwAuthenticate.ToString());
        var metadata = await browser.GetFromJsonAsync<JsonElement>("/.well-known/oauth-protected-resource");
        Assert.Equal("http://localhost/mcp", metadata.GetProperty("resource").GetString());
        var discovery = await browser.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        Assert.Contains("connect/token", discovery.GetProperty("token_endpoint").GetString());
        var invalid = await browser.GetAsync(AuthorizationUrl().Replace(Uri.EscapeDataString(Callback), Uri.EscapeDataString("https://evil.example/callback")));
        Assert.Null(invalid.Headers.Location);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
    }

    [Fact]
    public async Task 別OriginとURL内のトークンとAPIキーへのSQL注入を拒否する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        using var origin = McpRequest(tokens.AccessToken);
        origin.Headers.Add("Origin", "https://evil.example");
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.SendAsync(origin)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync("/mcp?access_token=" + tokens.AccessToken)).StatusCode);
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        var injected = await PostAsync(browser, url, page, new()
        {
            ["decision"] = "login",
            ["apiKey"] = "alice' OR 1=1 --"
        });
        Assert.DoesNotContain("name=\"ticket\"", await injected.Content.ReadAsStringAsync());
        Assert.Empty(factory.Upstream.Keys);
    }

    [Fact]
    public async Task セッションIDは他の利用者のトークンで再利用できない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var alice = await AuthorizeAsync(browser);
        using var first = McpRequest(alice.AccessToken);
        var response = await browser.SendAsync(first);
        var session = response.Headers.GetValues("Mcp-Session-Id").Single();
        Assert.NotEqual("upstream-session", session);
        using var sameUser = McpRequest(alice.AccessToken);
        sameUser.Headers.Add("Mcp-Session-Id", session);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(sameUser)).StatusCode);
        Assert.Equal("upstream-session", factory.Upstream.LastSession);
        var bob = await AuthorizeAsync(browser, loginId: "bob");
        using var other = McpRequest(bob.AccessToken);
        other.Headers.Add("Mcp-Session-Id", session);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.SendAsync(other)).StatusCode);
    }

    [Fact]
    public async Task リフレッシュとトークン失効が動作する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var refresh = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = tokens.RefreshToken }));
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        var revocation = await browser.PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["client_id"] = "test-client", ["token"] = tokens.AccessToken, ["token_type_hint"] = "access_token" }));
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);
        using var request = McpRequest(tokens.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task Sqliteの整理は失効済みのトークンだけを消し有効なトークンは残す()
    {
        using var factory = new BridgeFactory();
        if (factory.IsKvs)
        {
            // KVS モードの整理は KvsMaintenance の役目。ここは SQLite モードの確認。
            return;
        }

        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        var scopes = factory.Services.GetRequiredService<IServiceScopeFactory>();
        // 保持期間（作成から 1 日）を過ぎた状態を作るため、閾値を未来にする。
        var future = DateTimeOffset.UtcNow.AddDays(2);

        // 交換済みの認可コードは使用済みなので、最初の整理で消える。有効なアクセス・リフレッシュトークンは残る。
        await SqliteMaintenance.PruneAsync(scopes, future, CancellationToken.None);
        var before = await CountTokensAsync(scopes);
        Assert.Equal(2, before);
        await SqliteMaintenance.PruneAsync(scopes, future, CancellationToken.None);
        Assert.Equal(before, await CountTokensAsync(scopes));

        var revocation = await browser.PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["client_id"] = "test-client", ["token"] = tokens.AccessToken, ["token_type_hint"] = "access_token" }));
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);
        await SqliteMaintenance.PruneAsync(scopes, future, CancellationToken.None);
        Assert.True(await CountTokensAsync(scopes) < before);

        // 閾値より新しいものは、失効済みでも消さない。
        var again = await AuthorizeAsync(browser);
        var revoke2 = await browser.PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["client_id"] = "test-client", ["token"] = again.AccessToken, ["token_type_hint"] = "access_token" }));
        Assert.Equal(HttpStatusCode.OK, revoke2.StatusCode);
        var kept = await CountTokensAsync(scopes);
        await SqliteMaintenance.PruneAsync(scopes, DateTimeOffset.UtcNow.AddDays(-1), CancellationToken.None);
        Assert.Equal(kept, await CountTokensAsync(scopes));

        // 有効なリフレッシュトークンは整理のあとも使える。
        var refresh = await browser.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["client_id"] = "test-client", ["refresh_token"] = tokens.RefreshToken }));
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
    }

    private static async Task<int> CountTokensAsync(IServiceScopeFactory scopes)
    {
        await using var scope = scopes.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictTokenManager>();
        return (int)await manager.CountAsync();
    }

    [Fact]
    public async Task 同じ接続元のAPIキー認証は失敗回数制限で拒否する()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var login = await browser.GetStringAsync(url);
        for (var i = 0; i < 5; i++)
        {
            await PostAsync(browser, url, login, new() { ["decision"] = "login", ["apiKey"] = "wrong" });
        }

        var correct = await PostAsync(browser, url, login, new() { ["decision"] = "login", ["apiKey"] = "original-key" });
        Assert.DoesNotContain("name=\"ticket\"", await correct.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task ログインIDなしでAPIキーだけで認証しキーを画面へ返さない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        Assert.DoesNotContain("name=\"loginId\"", page);
        Assert.DoesNotContain("name=\"password\"", page);
        Assert.Contains("name=\"apiKey\"", page);
        var accepted = await PostAsync(browser, url, page, new()
        {
            ["decision"] = "login",
            ["apiKey"] = "original-key"
        });
        var html = await accepted.Content.ReadAsStringAsync();
        Assert.Contains("name=\"ticket\"", html);
        Assert.Contains("alice", html);
        Assert.DoesNotContain("original-key", html);
    }
    private const string Callback = "https://client.example/callback";
    private static string NewPfx(string subject, int days)
    {
        using var rsa = RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(days));
        return Convert.ToBase64String(certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx));
    }
    private static string Thumbprint(string pfxBase64)
    {
        using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
            Convert.FromBase64String(pfxBase64), null);
        return certificate.Thumbprint;
    }
    private static void UseCertificates(BridgeOptions options, string signing, string encryption)
    {
        options.SigningCertificateBase64 = signing;
        options.EncryptionCertificateBase64 = encryption;
    }
    private static readonly string Verifier = new('a', 64);
    private static string AuthorizationUrl() => "/connect/authorize?client_id=test-client&response_type=code&scope=mcp%20offline_access"
        + $"&redirect_uri={Uri.EscapeDataString(Callback)}&state=test-state&resource=http%3A%2F%2Flocalhost%2Fmcp&code_challenge_method=S256&code_challenge="
        + Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));
    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    private static string Hidden(string html, string name) => WebUtility.HtmlDecode(
        Regex.Match(html, $"name=\"{name}\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
    private static async Task<string> PageAsync(HttpClient client, string url)
    {
        var response = await client.GetAsync(url);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);
        return body;
    }
    private static Task<HttpResponseMessage> PostAsync(HttpClient browser, string url, string html, Dictionary<string, string> form)
    {
        form["__RequestVerificationToken"] = Hidden(html, "__RequestVerificationToken");
        form["requestTicket"] = Hidden(html, "requestTicket");
        var action = WebUtility.HtmlDecode(Regex.Match(html, "<form[^>]*action=\"([^\"]+)\"").Groups[1].Value);
        return browser.PostAsync(action.Length > 0 ? action : url, new FormUrlEncodedContent(form));
    }
    private static async Task<string> GetCodeAsync(HttpClient browser, string loginId = "alice")
    {
        var url = AuthorizationUrl();
        var page = await PageAsync(browser, url);
        var loggedIn = await PostAsync(browser, url, page, new()
        {
            ["decision"] = "login",
            ["apiKey"] = loginId == "bob" ? "bob-key" : loginId == "shared" ? "shared-key" : "original-key"
        });
        var consent = await loggedIn.Content.ReadAsStringAsync();
        var approval = await PostAsync(browser, url, consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        approval = await browser.GetAsync(approval.Headers.Location);
        Assert.True(approval.StatusCode == HttpStatusCode.Redirect, await approval.Content.ReadAsStringAsync());
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(approval.Headers.Location!.Query);
        Assert.Equal("test-state", values["state"]);
        return values["code"].ToString();
    }
    private static Task<HttpResponseMessage> ExchangeAsync(HttpClient client, string code, string verifier) =>
        client.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = "test-client",
            ["code"] = code,
            ["redirect_uri"] = Callback,
            ["code_verifier"] = verifier,
            ["resource"] = "http://localhost/mcp"
        }));
    private static async Task<Tokens> AuthorizeAsync(HttpClient browser, string loginId = "alice")
    {
        var code = await GetCodeAsync(browser, loginId);
        var response = await ExchangeAsync(browser, code, Verifier);
        var payload = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, payload);
        var json = JsonDocument.Parse(payload).RootElement;
        return new Tokens(json.GetProperty("access_token").GetString()!, json.GetProperty("refresh_token").GetString()!);
    }
    private static HttpRequestMessage McpRequest(string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/mcp") { Content = new StringContent("{\"jsonrpc\":\"2.0\",\"id\":1}", Encoding.UTF8, "application/json") };
        request.Headers.Authorization = new("Bearer", token);
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        return request;
    }
    private sealed record Tokens(string AccessToken, string RefreshToken);

    private sealed class BridgeFactory : WebApplicationFactory<Program>
    {
        // 独立ホスト間で同じ鍵を使い、KVS の状態共有も検証する。
        private static readonly Lazy<string> CertificateBase64 = new(() =>
        {
            using var rsa = RSA.Create(2048);
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                "CN=HTTP test only", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            return Convert.ToBase64String(certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx));
        });
        public static System.Security.Cryptography.X509Certificates.X509Certificate2 SigningCertificate()
            => System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(CertificateBase64.Value), null);
        public string Root { get; }
        public UpstreamHandler Upstream { get; } = new();
        public bool IsKvs => !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("MCP_TEST_KVS_CONNECTION"));
        public string KvsPrefix { get; }
        private readonly bool _dynamicRegistration;
        private readonly string _issuer;
        private readonly string _upstream;
        private readonly Action<IServiceCollection>? _configureServices;
        public BridgeFactory(bool dynamicRegistration = false,
            string issuer = "http://localhost/", string upstream = "http://localhost/pleasanter/", string? kvsPrefix = null, int maxDynamicClients = 100,
            string? root = null, Action<BridgeOptions>? configure = null, Action<IServiceCollection>? configureServices = null,
            string? legacySharedSetting = null)
        {
            _configureServices = configureServices;
            Root = root ?? Path.Combine(Path.GetTempPath(), "mcp-bridge-test-" + Guid.NewGuid().ToString("N"));
            KvsPrefix = kvsPrefix ?? "test-" + Guid.NewGuid().ToString("N");
            _dynamicRegistration = dynamicRegistration;
            _issuer = issuer;
            _upstream = upstream;
            Directory.CreateDirectory(Path.Combine(Root, "App_Data", "Parameters"));
            var parameters = Path.Combine(Root, "App_Data", "Parameters");
            var bridgeOptions = new BridgeOptions
            {
                Enabled = true,
                Issuer = _issuer,
                PleasanterUrl = _upstream,
                AllowDevelopmentHttp = true,
                StateStore = IsKvs ? "Redis" : "Sqlite",
                KvsConnectionString = Environment.GetEnvironmentVariable("MCP_TEST_KVS_CONNECTION") ?? "",
                KvsKeyPrefix = KvsPrefix,
                StateDirectory = Path.Combine(Root, "state"),
                SigningCertificateBase64 = CertificateBase64.Value,
                EncryptionCertificateBase64 = CertificateBase64.Value,
                Clients = [new OAuthClient { ClientId = "test-client", DisplayName = "Test Client", RedirectUris = [Callback] }],
                AllowDynamicClientRegistration = _dynamicRegistration,
                MaxDynamicClients = maxDynamicClients,
                AllowedRedirectUris = [Callback]
            };
            configure?.Invoke(bridgeOptions);
            var settings = JsonSerializer.SerializeToNode(bridgeOptions)!.AsObject();
            if (legacySharedSetting is not null)
            {
                settings["SharedApiKeyUserId"] = JsonNode.Parse(legacySharedSetting);
            }

            File.WriteAllText(Path.Combine(parameters, "General.json"), settings.ToJsonString());
            File.WriteAllText(Path.Combine(parameters, "Rds.json"), "{\"Dbms\":\"PostgreSQL\",\"Provider\":\"Local\",\"UserConnectionString\":\"Host=test-only;Username=wrapper_reader\",\"SqlCommandTimeOut\":30}");
            using var connection = UsersConnection();
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE IF NOT EXISTS Users (TenantId INTEGER, UserId INTEGER PRIMARY KEY, LoginId TEXT COLLATE RTRIM, Password TEXT, ApiKey TEXT COLLATE NOCASE,
                    Disabled INTEGER, Lockout INTEGER, PasswordExpirationTime TEXT NULL, LoginExpirationLimit TEXT NULL,
                    LoginExpirationPeriod INTEGER, LastLoginTime TEXT NULL, EnableSecretKey INTEGER, UserSettings TEXT NULL, DeptId INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS Groups (TenantId INTEGER, GroupId INTEGER PRIMARY KEY, Disabled INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS GroupMembers (GroupId INTEGER, DeptId INTEGER DEFAULT 0, UserId INTEGER DEFAULT 0, ChildGroup INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS GroupChildren (GroupId INTEGER, ChildId INTEGER);
                CREATE TABLE IF NOT EXISTS Tenants (TenantId INTEGER PRIMARY KEY, DisableApi INTEGER NULL, ContractSettings TEXT NULL);
                INSERT OR IGNORE INTO Tenants VALUES (1, 0, NULL);
                INSERT OR IGNORE INTO Users VALUES (1, 1, 'alice', @hash, 'original-key', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);
                INSERT OR IGNORE INTO Users VALUES (1, 2, 'shared', @hash, 'shared-key', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);
                INSERT OR IGNORE INTO Users VALUES (1, 3, 'bob', @hash, 'bob-key', 0, 0, NULL, NULL, 0, NULL, 1, NULL, 0);
                """;
            command.Parameters.AddWithValue("@hash", Convert.ToHexStringLower(SHA512.HashData(Encoding.UTF8.GetBytes("correct-password"))));
            command.ExecuteNonQuery();
        }
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development").UseContentRoot(Root);
            builder.UseSetting("Logging:LogLevel:Default", "Error");
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IPleasanterConnectionFactory>();
                services.AddSingleton<IPleasanterConnectionFactory>(new TestConnectionFactory(this));
                services.RemoveAll<HttpMessageInvoker>();
                services.AddSingleton(new HttpMessageInvoker(Upstream));
                _configureServices?.Invoke(services);
            });
        }
        public HttpClient Browser() => CreateClient(new WebApplicationFactoryClientOptions
        { BaseAddress = new Uri("http://localhost"), AllowAutoRedirect = false, HandleCookies = true });
        public SqliteConnection UsersConnection() => new($"Data Source={Path.Combine(Root, "users.db")}");
        public void Sql(string sql)
        {
            using var connection = UsersConnection(); connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = sql; command.ExecuteNonQuery();
        }
        // テナントの許可 IP アドレスを読むパスキーの試験だけが使う列（自動発行の試験は、自分で足す）。
        public void AddContractSettingsColumn()
        {
            using var connection = UsersConnection(); connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM pragma_table_info('Tenants') WHERE name = 'ContractSettings'";
            if ((long)command.ExecuteScalar()! == 0)
            {
                Sql("ALTER TABLE Tenants ADD COLUMN ContractSettings TEXT NULL");
            }
        }
        public string ReadApiKey(int userId)
        {
            using var connection = UsersConnection(); connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT ApiKey FROM Users WHERE UserId = @userId";
            command.Parameters.AddWithValue("@userId", userId);
            return (string)command.ExecuteScalar()!;
        }
        public void ChangeUser(string column, string value, int userId = 1)
        {
            using var connection = UsersConnection(); connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = $"UPDATE Users SET [{column}] = @value WHERE UserId = @userId";
            command.Parameters.AddWithValue("@userId", userId);
            command.Parameters.AddWithValue("@value", value); command.ExecuteNonQuery();
        }
    }
    private sealed class TestConnectionFactory(BridgeFactory factory) : IPleasanterConnectionFactory
    {
        public System.Data.Common.DbConnection Create() => factory.UsersConnection();
    }
    private sealed class UpstreamHandler : HttpMessageHandler
    {
        public HttpContent? ContentOverride { get; set; }
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public List<string> Keys { get; } = [];
        public bool ReceivedAuthorization { get; private set; }
        public bool ReceivedCookie { get; private set; }
        public string? LastForwardedFor { get; private set; }
        public string? LastSession { get; private set; }
        public string[] LastAccept { get; private set; } = [];
        public HttpMethod? LastMethod { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("/pleasanter/mcp", request.RequestUri!.AbsolutePath);
            // 本物の上流と同じように、要求本文を読み切る（監査の写し取りの確認に要る）。
            if (request.Content is not null)
            {
                await request.Content.CopyToAsync(Stream.Null, cancellationToken);
            }

            Keys.Add(request.Headers.GetValues("X-API-Key").Single());
            ReceivedAuthorization |= request.Headers.Contains("Authorization");
            ReceivedCookie |= request.Headers.Contains("Cookie");
            LastForwardedFor = request.Headers.TryGetValues("X-Forwarded-For", out var forwardedFor) ? string.Join(",", forwardedFor) : null;
            LastSession = request.Headers.TryGetValues("Mcp-Session-Id", out var ids) ? ids.Single() : null;
            LastAccept = request.Headers.Accept.Select(value => value.MediaType!).ToArray();
            LastMethod = request.Method;
            var response = new HttpResponseMessage(Status) { Content = ContentOverride ?? new StringContent("{\"jsonrpc\":\"2.0\",\"result\":{}}", Encoding.UTF8, "application/json") };
            response.Headers.Add("Mcp-Session-Id", "upstream-session");
            return response;
        }
    }
}
