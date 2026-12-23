using System.Formats.Cbor;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// パスキーログインモード（#421）の試験。認証器は ES256 の模擬。実機の Pleasanter・認証器・ブラウザーは使わない。
public sealed partial class BridgeFlowTests
{
    private static BridgeFactory PasskeyFactory(CapturingLogs? logs = null, int maxAttempts = 20, bool withApiKey = false) => new(configure: o =>
    {
        o.LoginModes = withApiKey ? ["ApiKey", "Passkey"] : ["Passkey"];
        o.PasskeyLogin.RpId = "localhost";
        o.PasskeyLogin.MaxAttemptsPerIp = maxAttempts;
    }, configureServices: s =>
    {
        if (logs is not null)
        {
            s.AddLogging(b => { b.AddProvider(logs); b.AddFilter(null, LogLevel.Trace); });
        }
    });

    // 本体の形式（Passkeys の CredentialId・UserId・PasskeyData）で 1 件登録した模擬の認証器。
    private sealed class FakePasskey : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly byte[] _credentialId = RandomNumberGenerator.GetBytes(32);
        public string CredentialId => Base64Url(_credentialId);
        public string UserHandle { get; set; } = "1";
        public string Origin { get; set; } = "http://localhost";
        public string RpId { get; set; } = "localhost";
        public uint SignCount { get; set; }
        public bool BadSignature { get; set; }
        public byte Flags { get; set; } = 0x05;

        public void Register(BridgeFactory factory, int userId = 1, uint signCount = 0)
        {
            var point = _key.ExportParameters(false).Q;
            var cose = new CborWriter();
            cose.WriteStartMap(5);
            foreach (var (label, value) in new[] { (1, 2), (3, -7), (-1, 1) })
            {
                cose.WriteInt32(label);
                cose.WriteInt32(value);
            }

            cose.WriteInt32(-2);
            cose.WriteByteString(point.X!);
            cose.WriteInt32(-3);
            cose.WriteByteString(point.Y!);
            cose.WriteEndMap();
            var data = JsonSerializer.Serialize(new { PublicKey = Convert.ToBase64String(cose.Encode()), SignCount = signCount });
            factory.AddContractSettingsColumn();
            factory.Sql("CREATE TABLE IF NOT EXISTS Passkeys (CredentialId TEXT, UserId INTEGER, PasskeyData TEXT);"
                + $"INSERT INTO Passkeys VALUES ('{CredentialId}', {userId}, '{data}')");
        }

        public string Respond(string options)
        {
            using var document = JsonDocument.Parse(options);
            var clientData = JsonSerializer.SerializeToUtf8Bytes(new
            {
                type = "webauthn.get",
                challenge = document.RootElement.GetProperty("challenge").GetString(),
                origin = Origin,
            });
            var counter = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(counter, SignCount);
            byte[] authenticatorData = [.. SHA256.HashData(Encoding.UTF8.GetBytes(RpId)), Flags, .. counter];
            byte[] signed = [.. authenticatorData, .. SHA256.HashData(clientData)];
            var signature = _key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            if (BadSignature)
            {
                signature[^1] ^= 1;
            }

            return JsonSerializer.Serialize(new
            {
                id = CredentialId,
                rawId = CredentialId,
                type = "public-key",
                clientExtensionResults = new { },
                response = new
                {
                    authenticatorData = Base64Url(authenticatorData),
                    clientDataJSON = Base64Url(clientData),
                    signature = Base64Url(signature),
                    userHandle = Base64Url(Encoding.UTF8.GetBytes(UserHandle)),
                },
            });
        }

        public void Dispose() => _key.Dispose();
    }

    private static async Task<(string Page, string Options)> PasskeyStartAsync(HttpClient browser)
    {
        var url = AuthorizationUrl();
        var first = await PageAsync(browser, url);
        using var response = await browser.PostAsync("/account/passkey/start", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["requestTicket"] = Hidden(first, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(first, "__RequestVerificationToken")
        }));
        var page = await response.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("frame-ancestors 'none'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        var options = WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(page, "data-passkey-options=\"([^\"]*)\"").Groups[1].Value);
        Assert.NotEmpty(options);
        return (page, options);
    }

    private static async Task<string> PasskeyFinishAsync(HttpClient browser, string page, string assertion)
    {
        using var response = await PostAsync(browser, AuthorizationUrl(), page, new()
        {
            ["passkeyTicket"] = Hidden(page, "passkeyTicket"),
            ["assertion"] = assertion
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    private static async Task<string> PasskeySignInAsync(HttpClient browser, FakePasskey passkey)
    {
        var (page, options) = await PasskeyStartAsync(browser);
        return await PasskeyFinishAsync(browser, page, passkey.Respond(options));
    }

    [Fact]
    public async Task パスキーは既定で無効で受け口も画面の表示もない()
    {
        using var factory = new BridgeFactory();
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.DoesNotContain("/account/passkey", page);
        foreach (var path in new[] { "/account/passkey/start", "/account/passkey" })
        {
            using var post = await browser.PostAsync(path, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["requestTicket"] = Hidden(page, "requestTicket"),
                ["__RequestVerificationToken"] = Hidden(page, "__RequestVerificationToken")
            }));
            Assert.Equal(HttpStatusCode.NotFound, post.StatusCode);
        }

        Assert.False(File.Exists(Path.Combine(factory.Root, "state", "passkey.db")));
    }

    [Fact]
    public async Task パスキーから同意トークンMCPまで通り資格情報をログへ残さない()
    {
        var logs = new CapturingLogs();
        using var factory = PasskeyFactory(logs);
        using var passkey = new FakePasskey();
        passkey.Register(factory);
        using var browser = factory.Browser();
        var (page, options) = await PasskeyStartAsync(browser);
        var assertion = passkey.Respond(options);
        var consent = await PasskeyFinishAsync(browser, page, assertion);
        Assert.Contains("name=\"ticket\"", consent);
        Assert.DoesNotContain("original-key", consent);
        var approval = await PostAsync(browser, AuthorizationUrl(), consent, new() { ["decision"] = "approve", ["ticket"] = Hidden(consent, "ticket") });
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);
        var finalStep = await browser.GetAsync(approval.Headers.Location);
        var values = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(finalStep.Headers.Location!.Query);
        var token = await ExchangeAsync(browser, values["code"].ToString(), Verifier);
        var access = JsonDocument.Parse(await token.Content.ReadAsStringAsync()).RootElement.GetProperty("access_token").GetString()!;
        using var mcp = await browser.SendAsync(McpRequest(access));
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal(["original-key"], factory.Upstream.Keys);
        using var document = JsonDocument.Parse(assertion);
        var signature = document.RootElement.GetProperty("response").GetProperty("signature").GetString()!;
        Assert.DoesNotContain(logs.Messages, m => m.Contains(passkey.CredentialId) || m.Contains(signature) || m.Contains("original-key"));
    }

    [Theory]
    [InlineData("origin")]
    [InlineData("rpId")]
    [InlineData("signature")]
    [InlineData("userHandle")]
    [InlineData("counter")]
    [InlineData("userVerification")]
    [InlineData("unregistered")]
    public async Task 検証に合わないパスキーの応答は認証しない(string broken)
    {
        using var factory = PasskeyFactory();
        using var passkey = new FakePasskey();
        passkey.Register(factory, signCount: broken == "counter" ? 10u : 0);
        switch (broken)
        {
            case "origin": passkey.Origin = "http://localhost:8080"; break;
            case "rpId": passkey.RpId = "example.com"; break;
            case "signature": passkey.BadSignature = true; break;
            case "userHandle": passkey.UserHandle = "3"; break;
            case "counter": passkey.SignCount = 10; break;
            case "userVerification": passkey.Flags = 0x01; break;
            default: factory.Sql("DELETE FROM Passkeys"); break;
        }

        using var browser = factory.Browser();
        var page = await PasskeySignInAsync(browser, passkey);
        Assert.Contains("パスキーを確認できませんでした", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Fact]
    public async Task チャレンジは一度しか使えず再起動をまたいでもカウンターは戻せない()
    {
        using var factory = PasskeyFactory();
        using var passkey = new FakePasskey { SignCount = 5 };
        passkey.Register(factory);
        using var browser = factory.Browser();
        var (page, options) = await PasskeyStartAsync(browser);
        var assertion = passkey.Respond(options);
        Assert.Contains("name=\"ticket\"", await PasskeyFinishAsync(browser, page, assertion));
        // 同じ応答の再送はチャレンジが残っていないので通らない。
        Assert.Contains("パスキーを確認できませんでした", await PasskeyFinishAsync(browser, page, assertion));
        // DB の SignCount は 0 のままでも、ラッパーが受けた値より小さい応答は通さない。
        Assert.Contains("パスキーを確認できませんでした", await PasskeySignInAsync(browser, passkey));
        passkey.SignCount = 6;
        Assert.Contains("name=\"ticket\"", await PasskeySignInAsync(browser, passkey));
    }

    [Theory]
    [InlineData("Disabled", "1")]
    [InlineData("Lockout", "1")]
    [InlineData("LoginExpirationLimit", "2000-01-01 00:00:00")]
    public async Task 利用できない利用者はパスキーでも認証しない(string column, string value)
    {
        using var factory = PasskeyFactory();
        using var passkey = new FakePasskey();
        passkey.Register(factory);
        factory.ChangeUser(column, value);
        using var browser = factory.Browser();
        var page = await PasskeySignInAsync(browser, passkey);
        Assert.Contains("パスキーを確認できませんでした", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
    }

    [Fact]
    public async Task APIキーが未発行の利用者には発行せず案内する()
    {
        using var factory = PasskeyFactory();
        using var passkey = new FakePasskey();
        passkey.Register(factory);
        factory.ChangeUser("ApiKey", "");
        using var browser = factory.Browser();
        var page = await PasskeySignInAsync(browser, passkey);
        Assert.Contains("API キーが未発行", page);
        Assert.DoesNotContain("name=\"ticket\"", page);
        Assert.Equal("", factory.ReadApiKey(1));
    }

    [Fact]
    public async Task 失敗が接続元ごとの上限に達すると正しい応答も受け付けない()
    {
        using var factory = PasskeyFactory(maxAttempts: 2);
        using var passkey = new FakePasskey { BadSignature = true };
        passkey.Register(factory);
        using var browser = factory.Browser();
        for (var attempt = 0; attempt < 2; attempt++)
        {
            Assert.Contains("パスキーを確認できませんでした", await PasskeySignInAsync(browser, passkey));
        }

        passkey.BadSignature = false;
        Assert.Contains("試行回数が上限", await PasskeySignInAsync(browser, passkey));
    }

    [Fact]
    public async Task 別の認可要求のチャレンジは使えない()
    {
        using var factory = PasskeyFactory();
        using var passkey = new FakePasskey();
        passkey.Register(factory);
        using var browser = factory.Browser();
        var (page, options) = await PasskeyStartAsync(browser);
        var other = await PageAsync(browser, AuthorizationUrl().Replace("state=test-state", "state=other"));
        using var response = await browser.PostAsync("/account/passkey", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["requestTicket"] = Hidden(other, "requestTicket"),
            ["__RequestVerificationToken"] = Hidden(other, "__RequestVerificationToken"),
            ["passkeyTicket"] = Hidden(page, "passkeyTicket"),
            ["assertion"] = passkey.Respond(options)
        }));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task APIキーと併用すると両方のログインを出す()
    {
        using var factory = PasskeyFactory(withApiKey: true);
        using var browser = factory.Browser();
        var page = await PageAsync(browser, AuthorizationUrl());
        Assert.Contains("name=\"apiKey\"", page);
        Assert.Contains("/account/passkey/start", page);
    }

    [Theory]
    [InlineData("")]
    [InlineData("127.0.0.1")]
    [InlineData("LocalHost")]
    [InlineData("https://localhost")]
    public void RPIDが不正なパスキーの設定は起動を拒否する(string rpId)
    {
        using var factory = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["Passkey"];
            o.PasskeyLogin.RpId = rpId;
        });
        var error = Assert.Throws<InvalidOperationException>(() => factory.Browser());
        Assert.Contains("PasskeyLogin:RpId", error.Message);
    }

    [Fact]
    public void TOTP必須とパスキーは併用できない()
    {
        using var factory = new BridgeFactory(configure: o =>
        {
            o.LoginModes = ["ApiKey", "Passkey"];
            o.PasskeyLogin.RpId = "localhost";
            o.Totp.Required = true;
        });
        Assert.Throws<InvalidOperationException>(() => factory.Browser());
    }

    [Fact]
    public void パスキーの設定の綴り違いは値を出さず拒否する()
    {
        var general = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["PasskeyLogin:RpID_"] = "secret-value" }).Build();
        var error = Assert.Throws<InvalidOperationException>(() => PasskeyLoginConfigCheck.Validate(general));
        Assert.Contains("RpID_", error.Message);
        Assert.DoesNotContain("secret-value", error.Message);
    }

    [Theory]
    [InlineData("https://mcp.example.com/", "example.com", false)]
    [InlineData("https://mcp.example.com/wrapper/", "mcp.example.com", false)]
    [InlineData("https://mcp.example.com/", "pleasanter.example.com", true)]
    public void RPIDがIssuerの親ドメインでなければRelatedOriginが必要(string issuer, string rpId, bool needed) =>
        Assert.Equal(needed, new PasskeyLoginOptions { RpId = rpId }.NeedsRelatedOrigin(issuer));
}
