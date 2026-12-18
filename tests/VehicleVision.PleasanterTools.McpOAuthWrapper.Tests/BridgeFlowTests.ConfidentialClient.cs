using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 事前登録クライアントの機密クライアント（ClientType: confidential、#394）。受け入れ試験の内容は McpServer と同じにする。
public sealed partial class BridgeFlowTests
{
    // 試験専用の値（秘密ではない）。
    private const string ConfidentialSecret = "test-only-confidential-secret";
    private const string ClientSecretVariable = "MCP_GENERAL_Clients__0__ClientSecret";

    // 環境変数は起動（最初の Browser()）のときだけ読まれる。BridgeFlowTests は同じクラスの中で順に動くため、ほかの試験に影響しない。
    private static HttpClient StartWithSecret(BridgeFactory factory, string? secret)
    {
        Environment.SetEnvironmentVariable(ClientSecretVariable, secret);
        try
        {
            return factory.Browser();
        }
        finally
        {
            Environment.SetEnvironmentVariable(ClientSecretVariable, null);
        }
    }

    private static BridgeFactory ConfidentialFactory(string clientType = "confidential")
        => new(configure: o => o.Clients[0].ClientType = clientType);

    private static Task<HttpResponseMessage> ConfidentialExchangeAsync(HttpClient client, string code, string? verifier,
        string? postSecret = null, string? basicSecret = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Callback, ["resource"] = "http://localhost/mcp"
        };
        if (verifier is not null)
        {
            form["code_verifier"] = verifier;
        }

        return SendTokenAsync(client, form, postSecret, basicSecret);
    }

    private static Task<HttpResponseMessage> SendTokenAsync(HttpClient client, Dictionary<string, string> form, string? postSecret, string? basicSecret)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token");
        if (basicSecret is not null)
        {
            // client_secret_basic（RFC 6749 2.3.1。ID とシークレットは application/x-www-form-urlencoded で符号化してから Base64 にする）。
            var raw = Uri.EscapeDataString("test-client") + ":" + Uri.EscapeDataString(basicSecret);
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)));
        }
        else
        {
            form["client_id"] = "test-client";
        }

        if (postSecret is not null)
        {
            form["client_secret"] = postSecret;
        }

        request.Content = new FormUrlEncodedContent(form);
        return client.SendAsync(request);
    }

    private static async Task AssertInvalidClientAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, body);
        Assert.Equal(Errors.InvalidClient, JsonDocument.Parse(body).RootElement.GetProperty("error").GetString());
        Assert.DoesNotContain(ConfidentialSecret, body);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("public")]
    [InlineData("PUBLIC")]
    public async Task ClientType省略やpublicのクライアントはシークレットなしでPKCEだけで通る(string? clientType)
    {
        using var factory = new BridgeFactory(configure: o =>
        {
            if (clientType is not null)
            {
                o.Clients[0].ClientType = clientType;
            }
        });
        using var browser = factory.Browser();
        var tokens = await AuthorizeAsync(browser);
        Assert.NotEmpty(tokens.AccessToken);
        await using var scope = factory.Services.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var application = await manager.FindByClientIdAsync("test-client");
        var descriptor = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(descriptor, application!);
        Assert.Equal(ClientTypes.Public, descriptor.ClientType);
        Assert.Null(descriptor.ClientSecret);
    }

    [Fact]
    public async Task confidentialはシークレットなしや誤りではトークンを取得できない()
    {
        using var factory = ConfidentialFactory();
        using var browser = StartWithSecret(factory, ConfidentialSecret);
        var code = await GetCodeAsync(browser);
        await AssertInvalidClientAsync(await ConfidentialExchangeAsync(browser, code, Verifier));
        await AssertInvalidClientAsync(await ConfidentialExchangeAsync(browser, code, Verifier, postSecret: "wrong-secret"));
        await AssertInvalidClientAsync(await ConfidentialExchangeAsync(browser, code, Verifier, basicSecret: "wrong-secret"));
        await AssertInvalidClientAsync(await ConfidentialExchangeAsync(browser, code, Verifier, postSecret: ""));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task confidentialは正しいシークレットとPKCEでトークンを取得できる(bool basic)
    {
        using var factory = ConfidentialFactory();
        using var browser = StartWithSecret(factory, ConfidentialSecret);
        var postSecret = basic ? null : ConfidentialSecret;
        var basicSecret = basic ? ConfidentialSecret : null;
        var response = await ConfidentialExchangeAsync(browser, await GetCodeAsync(browser), Verifier, postSecret, basicSecret);
        var payload = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, payload);
        var json = JsonDocument.Parse(payload).RootElement;
        using var mcp = McpRequest(json.GetProperty("access_token").GetString()!);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(mcp)).StatusCode);

        // 更新トークンも、シークレットなしでは使えない。
        var refreshForm = () => new Dictionary<string, string>
        { ["grant_type"] = "refresh_token", ["refresh_token"] = json.GetProperty("refresh_token").GetString()! };
        await AssertInvalidClientAsync(await SendTokenAsync(browser, refreshForm(), null, null));
        // 失効エンドポイントも、シークレットなしでは受けない。
        var revokeRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/revoke")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["client_id"] = "test-client", ["token"] = json.GetProperty("refresh_token").GetString()! })
        };
        await AssertInvalidClientAsync(await browser.SendAsync(revokeRequest));
        var refreshed = await SendTokenAsync(browser, refreshForm(), postSecret, basicSecret);
        Assert.True(refreshed.IsSuccessStatusCode, await refreshed.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task confidentialでも正しいシークレットだけではPKCEなしで取得できない()
    {
        using var factory = ConfidentialFactory();
        using var browser = StartWithSecret(factory, ConfidentialSecret);
        // 認可要求に code_challenge がなければ受け付けない。
        var noPkce = "/connect/authorize?client_id=test-client&response_type=code&scope=mcp&state=s&redirect_uri="
            + Uri.EscapeDataString(Callback) + "&resource=" + Uri.EscapeDataString("http://localhost/mcp");
        Assert.NotEqual(HttpStatusCode.OK, (await browser.GetAsync(noPkce)).StatusCode);

        var withoutVerifier = await ConfidentialExchangeAsync(browser, await GetCodeAsync(browser), null, postSecret: ConfidentialSecret);
        Assert.Equal(HttpStatusCode.BadRequest, withoutVerifier.StatusCode);
        var wrongVerifier = await ConfidentialExchangeAsync(browser, await GetCodeAsync(browser), new string('b', 64), postSecret: ConfidentialSecret);
        Assert.Equal(HttpStatusCode.BadRequest, wrongVerifier.StatusCode);
        Assert.Equal(Errors.InvalidGrant, JsonDocument.Parse(await wrongVerifier.Content.ReadAsStringAsync()).RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task confidentialのシークレットはハッシュにして保存し再起動後も使える()
    {
        var root = Path.Combine(Path.GetTempPath(), "mcp-bridge-test-" + Guid.NewGuid().ToString("N"));
        var prefix = "test-" + Guid.NewGuid().ToString("N");
        using (var first = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o => o.Clients[0].ClientType = "Confidential"))
        {
            using var browser = StartWithSecret(first, ConfidentialSecret);
            await AssertStoredSecretIsHashedAsync(first);
        }

        // 再起動（既存の登録を更新する経路）でも平文にならず、同じシークレットで通る。
        using var second = new BridgeFactory(root: root, kvsPrefix: prefix, configure: o => o.Clients[0].ClientType = "confidential");
        using var again = StartWithSecret(second, ConfidentialSecret);
        await AssertStoredSecretIsHashedAsync(second);
        var response = await ConfidentialExchangeAsync(again, await GetCodeAsync(again), Verifier, basicSecret: ConfidentialSecret);
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
    }

    private static async Task AssertStoredSecretIsHashedAsync(BridgeFactory factory)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var application = await manager.FindByClientIdAsync("test-client");
        Assert.NotNull(application);
        var descriptor = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(descriptor, application);
        Assert.Equal(ClientTypes.Confidential, descriptor.ClientType);
        Assert.False(string.IsNullOrEmpty(descriptor.ClientSecret));
        Assert.DoesNotContain(ConfidentialSecret, descriptor.ClientSecret, StringComparison.Ordinal);
        Assert.True(await manager.ValidateClientSecretAsync(application, ConfidentialSecret));
    }

    [Fact]
    public void confidentialでシークレット未設定は起動時の検査でエラーになる()
    {
        using var factory = ConfidentialFactory();
        var error = Assert.Throws<InvalidOperationException>(() => StartWithSecret(factory, null));
        Assert.Contains("Clients:0:ClientType が confidential", error.Message);
        Assert.Contains(ClientSecretVariable, error.Message);
    }

    [Theory]
    [InlineData("public", null, true)]
    [InlineData("Public", null, true)]
    [InlineData("confidential", "s3cr3t-value", true)]
    [InlineData("CONFIDENTIAL", "s3cr3t-value", true)]
    [InlineData("secret", null, false)]
    [InlineData("", null, true)]
    [InlineData("   ", null, true)]
    [InlineData(null, null, true)]
    [InlineData(" confidential ", "s3cr3t-value", true)]
    public void 事前登録クライアントのClientTypeはpublicかconfidentialだけを受け付ける(string? clientType, string? secret, bool valid)
    {
        var options = new BridgeOptions
        {
            Clients = [new OAuthClient { ClientId = "a", RedirectUris = [Callback], ClientType = clientType!, ClientSecret = secret ?? "" }]
        };
        if (valid)
        {
            BridgeSetup.ValidateClients(options);
        }
        else
        {
            Assert.Contains("ClientType", Assert.Throws<InvalidOperationException>(() => BridgeSetup.ValidateClients(options)).Message);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void confidentialのシークレットが空なら環境変数の名前を示して止める(string secret)
    {
        var options = new BridgeOptions
        {
            Clients =
            [
                new OAuthClient { ClientId = "p", RedirectUris = [Callback] },
                new OAuthClient { ClientId = "c", RedirectUris = [Callback], ClientType = "confidential", ClientSecret = secret }
            ]
        };
        var error = Assert.Throws<InvalidOperationException>(() => BridgeSetup.ValidateClients(options));
        Assert.Contains("MCP_GENERAL_Clients__1__ClientSecret", error.Message);
    }

    [Fact]
    public void publicへのシークレットは起動時の検査でエラーになりシークレットを出さない()
    {
        using var factory = new BridgeFactory();
        var error = Assert.Throws<InvalidOperationException>(() => StartWithSecret(factory, ConfidentialSecret));
        Assert.Contains("confidential のときだけ", error.Message);
        Assert.DoesNotContain(ConfidentialSecret, error.ToString());
    }

    [Fact]
    public void シークレットをGeneral_jsonに書くと起動時の検査でエラーになりシークレットを出さない()
    {
        using var factory = ConfidentialFactory();
        var path = Path.Combine(factory.Root, "App_Data", "Parameters", "General.json");
        var settings = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
        settings["Clients"]![0]!["ClientSecret"] = ConfidentialSecret;
        File.WriteAllText(path, settings.ToJsonString());
        var error = Assert.Throws<InvalidOperationException>(() => factory.Browser());
        Assert.Contains("Clients:0:ClientSecret は General.json に書かず", error.Message);
        Assert.DoesNotContain(ConfidentialSecret, error.Message);
    }

    [Fact]
    public async Task 動的登録のクライアントはconfidentialの設定があっても公開クライアントのまま()
    {
        using var factory = new BridgeFactory(dynamicRegistration: true, configure: o => o.Clients[0].ClientType = "confidential");
        using var browser = StartWithSecret(factory, ConfidentialSecret);
        var registered = await browser.PostAsync("/connect/register", new StringContent(
            "{\"client_name\":\"dcr\",\"redirect_uris\":[\"" + Callback + "\"],\"token_endpoint_auth_method\":\"none\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        var id = JsonDocument.Parse(await registered.Content.ReadAsStringAsync()).RootElement.GetProperty("client_id").GetString()!;
        await using var scope = factory.Services.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var dcr = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(dcr, (await manager.FindByClientIdAsync(id))!);
        Assert.Equal(ClientTypes.Public, dcr.ClientType);
        Assert.Null(dcr.ClientSecret);
        var rejected = await browser.PostAsync("/connect/register", new StringContent(
            "{\"client_name\":\"dcr\",\"redirect_uris\":[\"" + Callback + "\"],\"token_endpoint_auth_method\":\"client_secret_post\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
    }
}
