using System.Collections.Specialized;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using System.Text;
using System.Xml.Linq;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// SAML 連携ログインモード（#255）の、ITfoxtec.Identity.Saml2（BSD-3-Clause）との接点。ASP.NET Core には依存しない（入力と出力だけ）。
// 署名の検証（XML 署名）と XML の読み取りだけをライブラリへ任せ、条件の検査は純粋な規則（SamlRules）で行う。
// 署名のないアサーションは SamlRules.Check が拒否する（署名を黙って通さない）。
internal static class SamlProtocol
{
    // 応答の Base64 の長さの上限（フォームの上限と合わせる）。
    public const int MaxResponseChars = 256 * 1024;

    private static Saml2Configuration Configuration(string spEntityId, string idpEntityId, Uri ssoUrl, IReadOnlyList<X509Certificate2> certificates,
        SamlSpKeys? sp = null) => new()
    {
        Issuer = spEntityId,
        AllowedIssuer = idpEntityId,
        SingleSignOnDestination = ssoUrl,
        AllowedAudienceUris = [spEntityId],
        SignatureValidationCertificates = [.. certificates],
        // 管理者が配置（またはメタデータから取得）した IdP の署名鍵へ固定する。自己署名の IdP 証明書も許可するが、
        // 応答に含まれる任意の KeyInfo は信用しない（証明書の連鎖の検証はしない。有効期間は呼び出し側で確かめる）。
        CertificateValidationMode = X509CertificateValidationMode.None,
        RevocationMode = X509RevocationMode.NoCheck,
        SignatureValidationAlgorithms = [Saml2SecurityAlgorithms.RsaSha256Signature, Saml2SecurityAlgorithms.RsaSha384Signature,
            Saml2SecurityAlgorithms.RsaSha512Signature],
        AudienceRestricted = true,
        SaveBootstrapContext = false,
        SignAuthnRequest = sp?.Signing is not null,
        SigningCertificate = sp?.Signing,
        SignatureAlgorithm = Saml2SecurityAlgorithms.RsaSha256Signature,
        DecryptionCertificates = [.. sp?.Decryption ?? []]
    };

    // AuthnRequest（HTTP-Redirect）。要求の ID と、IdP へ送る URL（RelayState 付き）を返す。
    public static (string RequestId, string RedirectUrl) CreateRequest(string spEntityId, string idpEntityId, string ssoUrl, string acsUrl,
        string relayState, bool forceAuthn, SamlSpKeys? sp = null)
    {
        var request = new Saml2AuthnRequest(Configuration(spEntityId, idpEntityId, new Uri(ssoUrl), [], sp))
        {
            AssertionConsumerServiceUrl = new Uri(acsUrl),
            ProtocolBinding = ProtocolBindings.HttpPost,
            ForceAuthn = forceAuthn
        };
        var binding = new Saml2RedirectBinding { RelayState = relayState };
        binding.Bind(request);
        return (request.IdAsString, binding.RedirectLocation.AbsoluteUri);
    }

    // 応答を読み、署名を検証し、事実（SamlAssertionFacts）を取り出す。失敗は理由の分類（値は含めない）。
    // 署名の失敗かどうかを呼び出し側が区別できるよう、SignatureFailure も返す（メタデータの取り直しの契機）。
    public static (SamlAssertionFacts? Facts, string? Failure, bool SignatureFailure) Read(string encodedResponse, SamlExpectation expected,
        string ssoUrl, IReadOnlyList<X509Certificate2> certificates, SamlSpKeys? sp = null)
    {
        string xml;
        try
        {
            xml = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encodedResponse));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return (null, "応答が Base64 の XML ではない", false);
        }

        var decrypts = sp is { Decryption.Count: > 0 };
        if (SamlRules.CheckStructure(xml, decrypts) is { } structure)
        {
            return (null, structure, false);
        }

        if (certificates.Count == 0)
        {
            return (null, "有効な IdP の署名用の証明書がない", false);
        }

        Saml2AuthnResponse response;
        try
        {
            response = new Saml2AuthnResponse(Configuration(expected.SpEntityId, expected.IdpEntityId, new Uri(ssoUrl), certificates, sp));
            new Saml2PostBinding().Unbind(new ITfoxtec.Identity.Saml2.Http.HttpRequest
            {
                Method = "POST", Form = new NameValueCollection { ["SAMLResponse"] = encodedResponse }
            }, response);
        }
        // 検証の失敗（署名・形式・受け手・有効期限）の例外には、未検証の XML の一部が含まれ得るため、型の名前だけを残す。
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            var signature = ex.GetType().Name.Contains("Signature", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("signature", StringComparison.OrdinalIgnoreCase);
            return (null, "署名またはアサーションの検証に失敗（" + ex.GetType().Name + "）", signature);
        }

        var assertion = response.Saml2SecurityToken?.Assertion;
        if (assertion is null)
        {
            return (null, "検証済みのアサーションがない", false);
        }

        // 復号した後の XML でも、アサーションがちょうど 1 つであること（暗号化の中に別のアサーションを隠す形を通さない）。
        if (decrypts)
        {
            xml = response.XmlDocument.OuterXml;
            if (SamlRules.CheckDecrypted(xml) is { } decrypted)
            {
                return (null, decrypted, false);
            }
        }

        var facts = new SamlAssertionFacts(
            StatusCode: response.Status == Saml2StatusCodes.Success ? SamlRules.SuccessStatus : response.Status.ToString(),
            ResponseIssuer: response.Issuer,
            AssertionIssuer: assertion.Issuer?.Value,
            Destination: response.Destination?.AbsoluteUri,
            ResponseInResponseTo: response.InResponseToAsString,
            AssertionId: assertion.Id?.Value,
            AssertionSigned: AssertionHasSignature(xml),
            NotBefore: assertion.Conditions?.NotBefore,
            NotOnOrAfter: assertion.Conditions?.NotOnOrAfter,
            AudienceRestrictions: (assertion.Conditions?.AudienceRestrictions ?? []).Select(r => (IReadOnlyList<string>)r.Audiences.ToList()).ToList(),
            Confirmations: (assertion.Subject?.SubjectConfirmations ?? []).Select(c => new SamlConfirmationFacts(
                c.Method?.AbsoluteUri, c.SubjectConfirmationData?.Recipient?.AbsoluteUri, c.SubjectConfirmationData?.InResponseTo?.Value,
                c.SubjectConfirmationData?.NotBefore, c.SubjectConfirmationData?.NotOnOrAfter)).ToList(),
            NameId: assertion.Subject?.NameId?.Value,
            Attributes: assertion.Statements.OfType<Microsoft.IdentityModel.Tokens.Saml2.Saml2AttributeStatement>()
                .SelectMany(s => s.Attributes).Select(a => new SamlAttributeFacts(a.Name, a.Values.ToList())).ToList(),
            AuthnInstants: assertion.Statements.OfType<Microsoft.IdentityModel.Tokens.Saml2.Saml2AuthenticationStatement>()
                .Select(s => s.AuthenticationInstant.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(s.AuthenticationInstant, DateTimeKind.Utc) : s.AuthenticationInstant.ToUniversalTime()).ToList());
        return (facts, null, false);
    }

    // アサーションの直下に XML 署名があること（署名の中身はライブラリが検証済み）。
    private static bool AssertionHasSignature(string xml)
    {
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        var assertion = XDocument.Parse(xml).Descendants(saml + "Assertion").SingleOrDefault();
        return assertion?.Elements(ds + "Signature").Count() == 1;
    }
}
