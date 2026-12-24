using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 実在の IdP（Keycloak）との相性の試験（#367）。環境変数 MCP_TEST_KEYCLOAK_DIR が無ければスキップする。
// 環境の作り方は _development/tests/keycloak-ci/README.md（up.sh が Keycloak を起動し、試験用の資格情報を keycloak.env に乱数で作る）。
// ラッパーは試験のホストで動かしたまま、Keycloak のログイン画面を HttpClient で操作する（Pleasanter・nginx・ブラウザーは使わない）。
public sealed partial class BridgeFlowTests
{
    private static readonly string? KeycloakDirectory = Environment.GetEnvironmentVariable("MCP_TEST_KEYCLOAK_DIR");

    private sealed class KeycloakFactAttribute : FactAttribute
    {
        public KeycloakFactAttribute()
        {
            if (string.IsNullOrEmpty(KeycloakDirectory))
            {
                Skip = "MCP_TEST_KEYCLOAK_DIR が未設定のためスキップ（実機の Keycloak が必要）";
            }
        }
    }

    private const string KeycloakRealm = "vv367";
    private const string KeycloakOidcClient = "vv367-wrapper";
    private const string KeycloakUnsignedEntityId = "urn:vv367:unsigned-assertion";
    private const string KeycloakWrapperOrigin = "http://localhost/";

    private sealed record KeycloakEnv(string Url, string UserPassword, string ClientSecret)
    {
        public string RealmUrl => $"{Url}/realms/{KeycloakRealm}";
    }

    private static readonly SemaphoreSlim KeycloakSetupLock = new(1, 1);
    private static KeycloakEnv? keycloakEnv;

    // 試験用の realm・クライアント・利用者を作る（資格情報は keycloak.env から読み、出力しない）。プロセスで 1 回だけ。
    private static async Task<KeycloakEnv> KeycloakAsync()
    {
        await KeycloakSetupLock.WaitAsync();
        try
        {
            if (keycloakEnv is not null)
            {
                return keycloakEnv;
            }

            var values = File.ReadAllLines(Path.Combine(KeycloakDirectory!, "keycloak.env"))
                .Where(l => l.Contains('=')).ToDictionary(l => l[..l.IndexOf('=')], l => l[(l.IndexOf('=') + 1)..]);
            var env = new KeycloakEnv(values["KC_URL"], values["KC_USER_PASSWORD"], values["KC_CLIENT_SECRET"]);
            using var http = new HttpClient();
            using var tokenResponse = await http.PostAsync(env.Url + "/realms/master/protocol/openid-connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["client_id"] = "admin-cli",
                ["username"] = "kcadmin",
                ["password"] = values["KC_ADMIN_PASSWORD"]
            }));
            tokenResponse.EnsureSuccessStatusCode();
            var token = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync()).RootElement.GetProperty("access_token").GetString()!;
            http.DefaultRequestHeaders.Authorization = new("Bearer", token);

            async Task AdminPostAsync(string path, object body)
            {
                using var response = await http.PostAsync(env.Url + "/admin" + path, new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"));
                Assert.True(response.IsSuccessStatusCode, $"Keycloak の設定に失敗しました（{path}: {(int)response.StatusCode}）");
            }

            (await http.DeleteAsync($"{env.Url}/admin/realms/{KeycloakRealm}")).Dispose();
            await AdminPostAsync("/realms", new { realm = KeycloakRealm, enabled = true, sslRequired = "none" });
            Dictionary<string, string> SamlAttributes(bool signAssertion) => new()
            {
                ["saml.client.signature"] = "false",
                ["saml.assertion.signature"] = signAssertion ? "true" : "false",
                ["saml.server.signature"] = "true",
                ["saml.signature.algorithm"] = "RSA_SHA256",
                ["saml_name_id_format"] = "username",
                ["saml_force_name_id_format"] = "true",
                ["saml.force.post.binding"] = "true",
                ["saml_assertion_consumer_url_post"] = FakeSamlIdp.Acs,
                ["saml.authnstatement"] = "true"
            };
            foreach (var (entityId, signAssertion) in new[] { (FakeSamlIdp.SpEntityId, true), (KeycloakUnsignedEntityId, false) })
            {
                await AdminPostAsync($"/realms/{KeycloakRealm}/clients", new
                {
                    clientId = entityId,
                    protocol = "saml",
                    enabled = true,
                    redirectUris = new[] { FakeSamlIdp.Acs },
                    attributes = SamlAttributes(signAssertion)
                });
            }

            await AdminPostAsync($"/realms/{KeycloakRealm}/clients", new
            {
                clientId = KeycloakOidcClient,
                protocol = "openid-connect",
                enabled = true,
                publicClient = false,
                secret = env.ClientSecret,
                standardFlowEnabled = true,
                directAccessGrantsEnabled = false,
                redirectUris = new[] { KeycloakWrapperOrigin + "account/oidc/callback" },
                attributes = new Dictionary<string, string> { ["pkce.code.challenge.method"] = "S256" }
            });
            foreach (var name in new[] { "alice", "bob" })
            {
                await AdminPostAsync($"/realms/{KeycloakRealm}/users", new
                {
                    username = name,
                    email = name + "@example.invalid",
                    emailVerified = true,
                    enabled = true,
                    firstName = name,
                    lastName = "Test",
                    credentials = new[] { new { type = "password", value = env.UserPassword, temporary = false } }
                });
            }

            return keycloakEnv = env;
        }
        finally
        {
            KeycloakSetupLock.Release();
        }
    }

    private sealed record KeycloakLogin(Uri? Redirect, string Html)
    {
        public string Field(string name) => WebUtility.HtmlDecode(
            Regex.Match(Html, $"name=\"{name}\"\\s+value=\"([^\"]*)\"", RegexOptions.IgnoreCase).Groups[1].Value);
    }

    // Keycloak のログイン画面を操作する。Keycloak 内の転送は追い、ラッパーへの戻りの転送（OIDC）か、ラッパーへ POST するフォーム（SAML）で止める。
    private static async Task<KeycloakLogin> KeycloakSignInAsync(KeycloakEnv env, Uri start, string username)
    {
        // Keycloak の Cookie（Version=1・SameSite=None など）は CookieContainer が受け付けないため、名前と値だけを自前で持ち回る。
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        var cookies = new Dictionary<string, string>();
        var keycloak = new Uri(env.Url);
        var request = new HttpRequestMessage(HttpMethod.Get, start);
        for (var step = 0; step < 12; step++)
        {
            if (cookies.Count > 0)
            {
                request.Headers.Add("Cookie", string.Join("; ", cookies.Select(c => $"{c.Key}={c.Value}")));
            }

            using var response = await http.SendAsync(request);
            if (response.Headers.TryGetValues("Set-Cookie", out var setCookies))
            {
                foreach (var setCookie in setCookies)
                {
                    var pair = setCookie.Split(';', 2)[0];
                    var eq = pair.IndexOf('=');
                    if (eq > 0)
                    {
                        cookies[pair[..eq]] = pair[(eq + 1)..];
                    }
                }
            }

            var uri = request.RequestUri!;
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var location = new Uri(uri, response.Headers.Location!);
                if (location.Authority != keycloak.Authority)
                {
                    return new KeycloakLogin(location, "");
                }

                request = new HttpRequestMessage(HttpMethod.Get, location);
                continue;
            }

            var html = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, $"Keycloak が {(int)response.StatusCode} を返しました（{uri.AbsolutePath}）");
            if (html.Contains("name=\"SAMLResponse\"", StringComparison.OrdinalIgnoreCase))
            {
                return new KeycloakLogin(null, html);
            }

            var form = Regex.Match(html, "<form[^>]*id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"", RegexOptions.IgnoreCase);
            if (!form.Success)
            {
                form = Regex.Match(html, "<form[^>]*action=\"([^\"]+)\"[^>]*id=\"kc-form-login\"", RegexOptions.IgnoreCase);
            }

            Assert.True(form.Success, $"Keycloak のログインフォームが見つかりません（{uri.AbsolutePath}）");
            request = new HttpRequestMessage(HttpMethod.Post, new Uri(uri, WebUtility.HtmlDecode(form.Groups[1].Value)))
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["username"] = username,
                    ["password"] = env.UserPassword,
                    ["credentialId"] = ""
                })
            };
        }

        throw new Xunit.Sdk.XunitException("Keycloak の転送が終わりません。");
    }

    private static BridgeFactory KeycloakSamlFactory(KeycloakEnv env, string? entityId = null)
        => new(configure: o =>
        {
            o.LoginModes = ["Saml"];
            o.Saml.IdpEntityId = env.RealmUrl;
            o.Saml.IdpMetadataUrl = env.RealmUrl + "/protocol/saml/descriptor";
            if (entityId is not null)
            {
                o.Saml.EntityId = entityId;
            }
        });

    private static BridgeFactory KeycloakOidcFactory(KeycloakEnv env)
        => new(configure: o =>
        {
            o.LoginModes = ["Oidc"];
            o.Oidc.Authority = env.RealmUrl;
            o.Oidc.ClientId = KeycloakOidcClient;
            o.Oidc.ClientSecret = env.ClientSecret;
            o.Oidc.Scopes = ["profile"];
            o.Oidc.MatchClaim = "preferred_username";
        });

    // SAML のログイン → キーが未発行 → 自動発行（#397）。書き込みは偽の Users（SQLite）へ行う。
    private static BridgeFactory KeycloakSamlAutoIssueFactory(KeycloakEnv env, SqliteKeyStore store)
    {
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.ConnectionStringVariable, "Host=test-only;Username=wrapper_writer");
        Environment.SetEnvironmentVariable(AutoIssueApiKeyOptions.HmacSecretVariable, AutoIssueSecretHex);
        var factory = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["Saml"];
            o.Saml.IdpEntityId = env.RealmUrl;
            o.Saml.IdpMetadataUrl = env.RealmUrl + "/protocol/saml/descriptor";
            o.AutoIssueApiKey.Enabled = true;
            o.AutoIssueApiKey.EvidenceLogPath = AutoIssueEvidence;
        }, configureServices: s =>
        {
            s.RemoveAll<IApiKeyStore>();
            s.AddSingleton<IApiKeyStore>(store);
        });
        AddIssueColumns(factory);
        store.Connect = factory.UsersConnection;
        factory.ChangeUser("ApiKey", "");
        return factory;
    }

    private static async Task<(string Body, string Xml)> KeycloakSamlRunAsync(KeycloakEnv env, HttpClient browser, string user = "alice",
        Func<string, string>? tamper = null)
    {
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        var login = await KeycloakSignInAsync(env, begin.IdpRedirect, user);
        var encoded = login.Field("SAMLResponse");
        var xml = Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
        if (tamper is not null)
        {
            encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(tamper(xml)));
        }

        var (_, body) = await SamlPostAsync(browser, encoded, login.Field("RelayState"));
        return (body, xml);
    }

    private static async Task<string> KeycloakOidcRunAsync(KeycloakEnv env, HttpClient browser, Func<Uri, Uri>? tamperAuthorize = null,
        Func<Uri, Uri>? tamperCallback = null)
    {
        using var first = await browser.GetAsync(AuthorizationUrl());
        using var start = await browser.GetAsync(first.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var authorize = start.Headers.Location!;
        Assert.StartsWith(env.RealmUrl + "/protocol/openid-connect/auth", authorize.AbsoluteUri);
        var login = await KeycloakSignInAsync(env, tamperAuthorize?.Invoke(authorize) ?? authorize, "alice");
        var callback = login.Redirect!;
        Assert.Equal("/account/oidc/callback", callback.AbsolutePath);
        var response = await browser.GetAsync(tamperCallback?.Invoke(callback) ?? callback);
        if (response.StatusCode == HttpStatusCode.Redirect)
        {
            response = await browser.GetAsync(response.Headers.Location);
        }

        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    [KeycloakFact]
    public async Task Keycloak_SAMLのログインから同意トークンMCPまで通る()
    {
        var env = await KeycloakAsync();
        using var factory = KeycloakSamlFactory(env);
        using var browser = factory.Browser();
        var (body, xml) = await KeycloakSamlRunAsync(env, browser);
        Assert.True(ReachedSamlConsent(body), body);
        Assert.Contains("alice", body);
        // 実在の IdP の応答は、レスポンスにもアサーションにも署名が付く（この試験の前提）。
        var response = XDocument.Parse(xml).Root!;
        Assert.Contains(response.Elements(), e => e.Name.LocalName == "Signature");
        Assert.Contains(response.Descendants(), e => e.Name.LocalName == "Assertion" && e.Elements().Any(c => c.Name.LocalName == "Signature"));
        await OidcMcpAsync(factory, browser, body);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
    }

    [KeycloakFact]
    public async Task Keycloak_SAMLのログインでキーがなければ自動発行して経路を証左にlogin_idp_samlと残す()
    {
        var env = await KeycloakAsync();
        var store = new SqliteKeyStore();
        using var factory = KeycloakSamlAutoIssueFactory(env, store);
        using var browser = factory.Browser();
        var (body, _) = await KeycloakSamlRunAsync(env, browser);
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

    [KeycloakFact]
    public async Task Keycloak_SAMLのアサーションに署名がなければレスポンスだけ署名されていても拒否する()
    {
        var env = await KeycloakAsync();
        using var factory = KeycloakSamlFactory(env, KeycloakUnsignedEntityId);
        using var browser = factory.Browser();
        var (body, xml) = await KeycloakSamlRunAsync(env, browser);
        // 前提の確認: レスポンスには署名があり、アサーションには署名がない（署名なしを黙認すると通ってしまう応答）。
        var response = XDocument.Parse(xml).Root!;
        Assert.Contains(response.Elements(), e => e.Name.LocalName == "Signature");
        Assert.DoesNotContain(response.Descendants(), e => e.Name.LocalName == "Assertion" && e.Elements().Any(c => c.Name.LocalName == "Signature"));
        Assert.False(ReachedSamlConsent(body), body);
        Assert.Contains(SamlFailedMessage, body);
    }

    [KeycloakFact]
    public async Task Keycloak_SAMLの署名済みの応答を書き換えると拒否する()
    {
        var env = await KeycloakAsync();
        using var factory = KeycloakSamlFactory(env);
        using var browser = factory.Browser();
        var (body, xml) = await KeycloakSamlRunAsync(env, browser, tamper: x => x.Replace(">alice<", ">bob<"));
        Assert.Contains(">alice<", xml);
        Assert.False(ReachedSamlConsent(body), body);
        Assert.Contains(SamlFailedMessage, body);
    }

    [KeycloakFact]
    public async Task Keycloak_OIDCのログインから同意トークンMCPまで通る()
    {
        var env = await KeycloakAsync();
        using var factory = KeycloakOidcFactory(env);
        using var browser = factory.Browser();
        var body = await KeycloakOidcRunAsync(env, browser);
        Assert.Contains("name=\"ticket\"", body);
        Assert.Contains("alice", body);
        await OidcMcpAsync(factory, browser, body);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
    }

    [KeycloakFact]
    public async Task Keycloak_OIDCのstateが一致しなければ拒否する()
    {
        var env = await KeycloakAsync();
        using var factory = KeycloakOidcFactory(env);
        using var browser = factory.Browser();
        var body = await KeycloakOidcRunAsync(env, browser, tamperCallback: uri => new Uri(Regex.Replace(uri.AbsoluteUri, "state=[^&]+", "state=forged")));
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains("Sign-in could not be confirmed", body);
    }

    [KeycloakFact]
    public async Task Keycloak_OIDCのnonceが一致しなければ拒否する()
    {
        var env = await KeycloakAsync();
        using var factory = KeycloakOidcFactory(env);
        using var browser = factory.Browser();
        // 認可要求の nonce を差し替えると、Keycloak は差し替えた値を入れた ID トークンを発行する（state・コードは正しい）。
        var body = await KeycloakOidcRunAsync(env, browser, tamperAuthorize: uri => new Uri(Regex.Replace(uri.AbsoluteUri, "nonce=[^&]+", "nonce=forged")));
        Assert.DoesNotContain("name=\"ticket\"", body);
        Assert.Contains(OidcFailedMessage, body);
    }
}
