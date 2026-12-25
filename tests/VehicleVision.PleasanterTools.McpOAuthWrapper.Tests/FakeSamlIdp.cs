using System.IO.Compression;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens.Saml2;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 試験用の偽の SAML の IdP。応答（署名付き）を、ITfoxtec.Identity.Saml2 で組み立てる（ラッパーの検証とは別の入力側）。
// 失敗系（署名不正・受け手の不一致・期限切れ・再生など）は、組み立てた応答を変更して再現する。実機（Keycloak）は _development/tests/saml-mode。
public sealed class FakeSamlIdp : IDisposable
{
    public const string EntityId = "https://idp.example.test/realms/lab";
    public const string SsoUrl = "http://127.0.0.1:9/sso";
    public const string SpEntityId = "http://localhost/account/saml/metadata";
    public const string Acs = "http://localhost/account/saml/acs";

    private readonly string directory = Path.Combine(Path.GetTempPath(), "mcp-saml-" + Guid.NewGuid().ToString("N"));
    public X509Certificate2 Certificate { get; }
    public string CertificatePath { get; }

    public FakeSamlIdp(string commonName = "Fake SAML IdP", DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        Directory.CreateDirectory(directory);
        using var rsa = RSA.Create(2048);
        Certificate = new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(notBefore ?? DateTimeOffset.UtcNow.AddDays(-1), notAfter ?? DateTimeOffset.UtcNow.AddDays(30));
        // 秘密鍵を含む証明書は、公開部分だけを配置し、署名には使い回しの Certificate（秘密鍵付き）を使う。
        CertificatePath = Path.Combine(directory, "idp.cer");
        File.WriteAllBytes(CertificatePath, Certificate.Export(X509ContentType.Cert));
        Certificate = X509CertificateLoader.LoadPkcs12(Certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    public string MetadataXml(string entityId = EntityId, string ssoUrl = SsoUrl, IEnumerable<X509Certificate2>? certificates = null)
    {
        XNamespace md = "urn:oasis:names:tc:SAML:2.0:metadata";
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        var keys = (certificates ?? [Certificate]).Select(c => new XElement(md + "KeyDescriptor", new XAttribute("use", "signing"),
            new XElement(ds + "KeyInfo", new XElement(ds + "X509Data", new XElement(ds + "X509Certificate", Convert.ToBase64String(c.Export(X509ContentType.Cert)))))));
        return new XElement(md + "EntityDescriptor", new XAttribute("entityID", entityId),
            new XElement(md + "IDPSSODescriptor", new XAttribute("protocolSupportEnumeration", "urn:oasis:names:tc:SAML:2.0:protocol"), keys,
                new XElement(md + "SingleSignOnService", new XAttribute("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"),
                    new XAttribute("Location", ssoUrl)))).ToString(SaveOptions.DisableFormatting);
    }

    // ラッパーが IdP へ送った要求（リダイレクトの URL）から、要求の ID・RelayState などを読む。
    public sealed record Request(string Id, string AcsUrl, string Issuer, bool ForceAuthn, string RelayState, string RawXml);

    public static Request ReadRequest(Uri redirect)
    {
        var query = QueryHelpers.ParseQuery(redirect.Query);
        using var input = new MemoryStream(Convert.FromBase64String(query["SAMLRequest"].ToString()));
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        using var reader = new StreamReader(deflate, Encoding.UTF8);
        var xml = reader.ReadToEnd();
        var root = XDocument.Parse(xml).Root!;
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
        return new Request((string)root.Attribute("ID")!, (string)root.Attribute("AssertionConsumerServiceURL")!,
            root.Element(saml + "Issuer")!.Value, (string?)root.Attribute("ForceAuthn") == "true", query["RelayState"].ToString(), xml);
    }

    // 署名付きの成功の応答（Base64）。configure は署名の前にトークンを変更する。
    public string Response(string requestId, string nameId = "alice", string? audience = null, Action<Saml2AuthnResponse>? configure = null,
        bool sign = true, Saml2AuthnResponseSignTypes signType = Saml2AuthnResponseSignTypes.SignAssertion, X509Certificate2? signer = null,
        string destination = Acs, IEnumerable<Claim>? extraClaims = null, string? issuer = null,
        X509Certificate2? encryptFor = null, string? dataEncryption = null, string? keyEncryption = null)
    {
        var configuration = new Saml2Configuration
        {
            Issuer = issuer ?? EntityId, SigningCertificate = signer ?? Certificate, AuthnResponseSignType = signType,
            EncryptionCertificate = encryptFor
        };
        configuration.EncryptionAlgorithm = dataEncryption ?? configuration.EncryptionAlgorithm;
        configuration.KeyEncryptionAlgorithm = keyEncryption ?? configuration.KeyEncryptionAlgorithm;
        var response = new Saml2AuthnResponse(configuration)
        {
            Destination = new Uri(destination), InResponseTo = requestId.Length > 0 ? new Saml2Id(requestId) : null, Status = Saml2StatusCodes.Success,
            ClaimsIdentity = new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, nameId), new Claim("displayName", "Test User"), .. extraClaims ?? []], "saml")
        };
        response.CreateSecurityToken(audience ?? SpEntityId);
        configure?.Invoke(response);
        if (!sign)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(response.ToXml().OuterXml));
        }

        var binding = new Saml2PostBinding();
        binding.Bind(response);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(binding.XmlDocument.OuterXml));
    }

    public static string Edit(string encoded, Func<string, string> edit)
        => Convert.ToBase64String(Encoding.UTF8.GetBytes(edit(Encoding.UTF8.GetString(Convert.FromBase64String(encoded)))));

    public void Dispose()
    {
        Certificate.Dispose();
        try { Directory.Delete(directory, true); } catch (IOException) { }
    }
}
