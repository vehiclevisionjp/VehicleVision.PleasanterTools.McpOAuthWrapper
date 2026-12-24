using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// SAML の暗号化アサーションと署名付き AuthnRequest（#463）の試験。IdP は試験用の偽の実装。実在の IdP では確認していない。
public sealed partial class BridgeFlowTests
{
    private const string SpKeyPassword = "test-sp-password";

    private sealed class SpKey : IDisposable
    {
        private readonly string directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "mcp-saml-sp-" + Guid.NewGuid().ToString("N"));
        public string Path { get; }
        public X509Certificate2 Public { get; }

        public SpKey(int bits = 2048)
        {
            Directory.CreateDirectory(directory);
            using var rsa = RSA.Create(bits);
            using var certificate = new CertificateRequest("CN=Test SP", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            Path = System.IO.Path.Combine(directory, "sp.pfx");
            File.WriteAllBytes(Path, certificate.Export(X509ContentType.Pfx, SpKeyPassword));
            Public = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
        }

        public void Dispose()
        {
            Public.Dispose();
            try { Directory.Delete(directory, true); } catch (IOException) { }
        }
    }

    private static Action<BridgeOptions> Decrypts(SpKey key) => o =>
    {
        o.Saml.DecryptionCertificatePaths = [key.Path];
        o.Saml.DecryptionCertificatePassword = SpKeyPassword;
    };

    private static async Task<bool> SamlReachesConsentAsync(BridgeFactory factory, Func<FakeSamlIdp.Request, string> response)
    {
        using var browser = factory.Browser();
        var (_, body) = await SamlRunAsync(browser, response);
        var reached = ReachedSamlConsent(body);
        Assert.Equal(!reached, body.Contains(SamlFailedMessage));
        return reached;
    }

    [Theory]
    [InlineData(null)]
    [InlineData("http://www.w3.org/2009/xmlenc11#aes256-gcm")]
    public async Task SAMLの暗号化アサーションを復号して受け付ける(string? algorithm)
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Decrypts(key));
        var encrypted = "";
        Assert.True(await SamlReachesConsentAsync(factory, r => encrypted = idp.Response(r.Id, encryptFor: key.Public, dataEncryption: algorithm)));
        var xml = Encoding.UTF8.GetString(Convert.FromBase64String(encrypted));
        Assert.Contains("EncryptedAssertion", xml);
        Assert.DoesNotContain("Test User", xml);
    }

    [Fact]
    public async Task SAMLの復号の鍵があっても署名した平文のアサーションは受け付ける()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Decrypts(key));
        Assert.True(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id)));
    }

    [Fact]
    public async Task SAMLの復号の鍵がなければ暗号化アサーションを拒否する()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp);
        Assert.False(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id, encryptFor: key.Public)));
    }

    [Fact]
    public async Task SAMLの暗号化アサーションでも署名と鍵と暗号の方式を確かめる()
    {
        using var idp = new FakeSamlIdp();
        using var other = new FakeSamlIdp("Other IdP");
        using var key = new SpKey();
        using var wrong = new SpKey();
        using var factory = SamlFactory(idp, Decrypts(key));
        // 応答だけに署名（アサーションは無署名）・別の鍵の署名・別の SP 向けの暗号化・RSA 1.5。
        Assert.False(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id, encryptFor: key.Public, signType: Saml2AuthnResponseSignTypes.SignResponse)));
        Assert.False(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id, encryptFor: key.Public, signer: other.Certificate)));
        Assert.False(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id, encryptFor: wrong.Public)));
        Assert.False(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id, encryptFor: key.Public,
            keyEncryption: "http://www.w3.org/2001/04/xmlenc#rsa-1_5")));
        Assert.True(await SamlReachesConsentAsync(factory, r => idp.Response(r.Id, encryptFor: key.Public)));
    }

    [Fact]
    public async Task SAMLの暗号化アサーションに別の参照や余分な要素を混ぜると拒否する()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Decrypts(key));
        Func<string, string>[] edits =
        [
            xml => Regex.Replace(xml, "<(\\w+:)?CipherValue>[^<]*</(\\w+:)?CipherValue>",
                "<CipherReference xmlns=\"http://www.w3.org/2001/04/xmlenc#\" URI=\"http://127.0.0.1:9/x\" />", RegexOptions.None, TimeSpan.FromSeconds(5)),
            xml => xml.Replace("</samlp:Response>",
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" /></samlp:Response>"),
            xml => xml.Replace("</samlp:Response>",
                "<saml2:Assertion xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_x\" /></samlp:Response>")
        ];
        foreach (var edit in edits)
        {
            var changed = false;
            Assert.False(await SamlReachesConsentAsync(factory, r =>
            {
                var original = idp.Response(r.Id, encryptFor: key.Public);
                var edited = FakeSamlIdp.Edit(original, edit);
                changed = edited != original;
                return edited;
            }));
            Assert.True(changed);
        }
    }

    [Fact]
    public async Task SAMLのAuthnRequestに署名しメタデータに公開証明書を載せる()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, o =>
        {
            o.Saml.SignAuthnRequest = true;
            o.Saml.SigningCertificatePath = key.Path;
            o.Saml.SigningCertificatePassword = SpKeyPassword;
        });
        using var browser = factory.Browser();
        var begin = await SamlBeginAsync(browser, AuthorizationUrl());
        var query = begin.IdpRedirect.Query.TrimStart('?');
        var at = query.IndexOf("&Signature=", StringComparison.Ordinal);
        Assert.True(at > 0);
        Assert.Contains("SigAlg=" + Uri.EscapeDataString("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"), query);
        var signature = Convert.FromBase64String(Uri.UnescapeDataString(query[(at + "&Signature=".Length)..]));
        using var rsa = key.Public.GetRSAPublicKey()!;
        Assert.True(rsa.VerifyData(Encoding.UTF8.GetBytes(query[..at]), signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        var metadata = await (await browser.GetAsync("/account/saml/metadata")).Content.ReadAsStringAsync();
        Assert.Contains("AuthnRequestsSigned=\"true\"", metadata);
        Assert.Contains("use=\"signing\"", metadata);
        Assert.Contains(Convert.ToBase64String(key.Public.RawData), metadata);
        Assert.DoesNotContain("use=\"encryption\"", metadata);
    }

    [Fact]
    public async Task SAMLの復号の証明書はメタデータに暗号化用として載せる()
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey();
        using var factory = SamlFactory(idp, Decrypts(key));
        using var browser = factory.Browser();
        var metadata = await (await browser.GetAsync("/account/saml/metadata")).Content.ReadAsStringAsync();
        Assert.Contains("AuthnRequestsSigned=\"false\"", metadata);
        Assert.Contains("use=\"encryption\"", metadata);
        Assert.Contains(Convert.ToBase64String(key.Public.RawData), metadata);
    }

    [Theory]
    [InlineData("nocert")]
    [InlineData("unused")]
    [InlineData("password")]
    [InlineData("small")]
    [InlineData("missing")]
    public void SAMLのSPの鍵の設定の誤りは起動時に拒否する(string kind)
    {
        using var idp = new FakeSamlIdp();
        using var key = new SpKey(kind == "small" ? 1024 : 2048);
        var error = Assert.ThrowsAny<Exception>(() =>
        {
            using var factory = SamlFactory(idp, o =>
            {
                o.Saml.SignAuthnRequest = kind != "unused";
                o.Saml.SigningCertificatePath = kind == "nocert" ? "" : kind == "missing" ? key.Path + ".none" : key.Path;
                o.Saml.SigningCertificatePassword = kind == "password" ? "wrong-secret-value" : SpKeyPassword;
            });
            using var browser = factory.Browser();
        });
        Assert.DoesNotContain("wrong-secret-value", error.ToString());
        Assert.Contains("SAML", error.ToString(), StringComparison.OrdinalIgnoreCase);
    }
}
