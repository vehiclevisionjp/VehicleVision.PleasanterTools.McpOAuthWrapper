using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// SAML 連携ログインモード（#255）の、ASP.NET Core にも SAML の部品にも依存しない純粋な規則。
// 入力は値（ファクト）、出力は判定だけ。将来の共通部品（Core.Security）へそのまま移せるように、HTTP・状態・設定の型を持ち込まない。
// 失敗の理由は内部ログ用の分類で、値（NameID・属性・アサーションの内容）は含めない。

public sealed record SamlConfirmationFacts(string? Method, string? Recipient, string? InResponseTo, DateTime? NotBefore, DateTime? NotOnOrAfter);

public sealed record SamlAttributeFacts(string Name, IReadOnlyList<string> Values);

// 署名検証済みのアサーションから取り出した事実。時刻は UTC。
public sealed record SamlAssertionFacts(
    string? StatusCode, string? ResponseIssuer, string? AssertionIssuer, string? Destination, string? ResponseInResponseTo,
    string? AssertionId, bool AssertionSigned,
    DateTime? NotBefore, DateTime? NotOnOrAfter,
    IReadOnlyList<IReadOnlyList<string>> AudienceRestrictions,
    IReadOnlyList<SamlConfirmationFacts> Confirmations,
    string? NameId, IReadOnlyList<SamlAttributeFacts> Attributes,
    IReadOnlyList<DateTime>? AuthnInstants = null);

// ラッパーが期待する値。RequestId は、この要求の開始時に作って Cookie へ入れたもの。
// RequireRecentAuthentication のとき、RequestIssuedUtc（ラッパーが AuthnRequest を発行した時刻。開始の Cookie の値）より新しい AuthnInstant を求める。
public sealed record SamlExpectation(string IdpEntityId, string SpEntityId, string AcsUrl, string RequestId, TimeSpan ClockSkew,
    bool RequireRecentAuthentication = false, DateTime? RequestIssuedUtc = null);

// 署名を検証した LogoutRequest（#464）の事実。時刻は UTC。
public sealed record SamlLogoutFacts(string Id, string? Destination, DateTime IssueInstant, DateTime? NotOnOrAfter, string NameId, string? RelayState = null);

public static class SamlRules
{
    public const string SuccessStatus = "urn:oasis:names:tc:SAML:2.0:status:Success";
    public const string BearerMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    // アサーションの条件を検査する。問題がなければ null、あれば理由の分類を返す。
    public static string? Check(SamlAssertionFacts facts, SamlExpectation expected, DateTime nowUtc)
    {
        if (facts.StatusCode != SuccessStatus)
        {
            return "応答の状態が成功ではない";
        }

        // 応答の発行者は省略できるが、あれば IdP でなければならない。アサーションの発行者は必須。
        if (facts.ResponseIssuer is not null && facts.ResponseIssuer != expected.IdpEntityId)
        {
            return "応答の発行者が IdP と違う";
        }

        if (facts.AssertionIssuer != expected.IdpEntityId)
        {
            return "アサーションの発行者が IdP と違う";
        }

        if (!facts.AssertionSigned)
        {
            return "アサーションに署名がない";
        }

        if (string.IsNullOrEmpty(facts.AssertionId))
        {
            return "アサーションの ID がない";
        }

        // 宛先（Destination）は省略させない。受け取った URL（ACS）と完全一致させる。
        if (facts.Destination != expected.AcsUrl)
        {
            return "宛先（Destination）が ACS と違う";
        }

        // 要求との対応（InResponseTo）。IdP 起点（要求なし）の応答はここで拒否する。
        if (facts.ResponseInResponseTo != expected.RequestId)
        {
            return "要求との対応（InResponseTo）が違う";
        }

        if (facts.NotOnOrAfter is not { } expires)
        {
            return "アサーションの有効期限（NotOnOrAfter）がない";
        }

        if (nowUtc >= expires + expected.ClockSkew)
        {
            return "アサーションの有効期限が切れている";
        }

        if (facts.NotBefore is { } notBefore && nowUtc < notBefore - expected.ClockSkew)
        {
            return "アサーションがまだ有効ではない（NotBefore）";
        }

        // 受け手（Audience）。制限は 1 つ以上必須で、どの制限にもこのラッパー（SP）の EntityId が含まれること。
        if (facts.AudienceRestrictions.Count == 0 || facts.AudienceRestrictions.Any(r => !r.Contains(expected.SpEntityId, StringComparer.Ordinal)))
        {
            return "宛先の制限（Audience）がこのラッパーと一致しない";
        }

        // ブラウザー経由の SSO は bearer の確認 1 件だけを受け付ける。
        if (facts.Confirmations.Count != 1)
        {
            return "主体の確認（SubjectConfirmation）が 1 件ではない";
        }

        var confirmation = facts.Confirmations[0];
        if (confirmation.Method != BearerMethod)
        {
            return "主体の確認の方法が bearer ではない";
        }

        if (confirmation.Recipient != expected.AcsUrl)
        {
            return "主体の確認の受け手（Recipient）が ACS と違う";
        }

        if (confirmation.InResponseTo != expected.RequestId)
        {
            return "主体の確認の要求との対応が違う";
        }

        if (confirmation.NotOnOrAfter is not { } confirmedUntil)
        {
            return "主体の確認の有効期限がない";
        }

        if (nowUtc >= confirmedUntil + expected.ClockSkew)
        {
            return "主体の確認の有効期限が切れている";
        }

        if (confirmation.NotBefore is { } confirmedFrom && nowUtc < confirmedFrom - expected.ClockSkew)
        {
            return "主体の確認がまだ有効ではない";
        }

        return expected.RequireRecentAuthentication ? CheckAuthnInstant(facts, expected, nowUtc) : null;
    }

    // 認証の新しさ（#332）。有効のときは、検証できなければ拒否する。分類は saml_authn_instant_* で、時刻は秘密ではないためログに含める。
    private static string? CheckAuthnInstant(SamlAssertionFacts facts, SamlExpectation expected, DateTime nowUtc)
    {
        if (facts.AuthnInstants is not { Count: > 0 } instants)
        {
            return "saml_authn_instant_missing（AuthnStatement／AuthnInstant がない）";
        }

        if (instants.Count != 1)
        {
            return "saml_authn_instant_ambiguous（AuthnStatement が複数）";
        }

        if (expected.RequestIssuedUtc is not { } issued || issued == default)
        {
            return "saml_authn_instant_no_baseline（要求の発行時刻を確かめられない）";
        }

        var instant = instants[0];
        if (instant <= issued - expected.ClockSkew)
        {
            return $"saml_authn_instant_stale（AuthnInstant {instant:O}、要求の発行 {issued:O}）";
        }

        if (instant > nowUtc + expected.ClockSkew)
        {
            return $"saml_authn_instant_future（AuthnInstant {instant:O}、現在 {nowUtc:O}）";
        }

        return null;
    }

    // Users との対応付けに使う値を集める。属性名を指定しなければ NameID。重複を除くのと「1 つだけ」の判定は、共通の層（IdpUserResolver）が行う。
    public static IReadOnlyCollection<string> MatchValues(SamlAssertionFacts facts, string matchAttribute)
    {
        if (matchAttribute.Length == 0)
        {
            return facts.NameId is { Length: > 0 } nameId ? [nameId] : [];
        }

        return facts.Attributes.Where(a => a.Name == matchAttribute).SelectMany(a => a.Values).ToList();
    }

    // 規則に使う属性の値（Attribute の Name が完全一致するものすべての値）。空の値は含めない。
    public static IReadOnlyList<string> AttributeValues(SamlAssertionFacts facts, string name)
        => facts.Attributes.Where(a => a.Name == name).SelectMany(a => a.Values).Where(v => !string.IsNullOrEmpty(v)).ToList();

    // SAML の応答（Base64 を復号した XML）の構造を、署名の検証の前に確かめる。
    // DTD・外部実体を禁止し、アサーションがちょうど 1 つ（応答の直下）であることを要求する。暗号化されたアサーションは、
    // 復号用の鍵があるとき（allowEncrypted）だけ、応答の直下の 1 つを受け付ける（#463）。
    // 署名ラッピング（署名された要素とは別の偽のアサーションを挿入する攻撃）の入口を、検証の前に塞ぐ。
    // 要求の無い応答（InResponseTo の無い Response。IdP 起点）か。案内ページ（#465）の振り分けにだけ使う。
    // 署名は検証しないため、この結果を根拠にログインや状態の変更をしてはならない。ルートの要素だけを読み、値は返さない。
    public static bool IsUnsolicitedResponse(string encodedResponse)
    {
        try
        {
            var xml = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encodedResponse));
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersFromEntities = 0, MaxCharactersInDocument = 1_000_000
            });
            return reader.MoveToContent() == XmlNodeType.Element && reader.LocalName == "Response"
                && reader.NamespaceURI == "urn:oasis:names:tc:SAML:2.0:protocol" && reader.GetAttribute("InResponseTo") is null;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or XmlException)
        {
            return false;
        }
    }

    public static string? CheckStructure(string xml, bool allowEncrypted = false)
    {
        XDocument document;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersFromEntities = 0, MaxCharactersInDocument = 1_000_000
            });
            document = XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException)
        {
            return "XML として読めない（DTD の禁止を含む）";
        }

        XNamespace samlp = "urn:oasis:names:tc:SAML:2.0:protocol";
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
        if (document.Root?.Name != samlp + "Response")
        {
            return "ルート要素が Response ではない";
        }

        if (allowEncrypted)
        {
            XNamespace xenc = XmlEncNamespace;
            if (document.Descendants(saml + "EncryptedAssertion").Any())
            {
                return CheckEncrypted(document);
            }

            // 復号の部品は文書内の EncryptedData をすべて復号するため、暗号化アサーション以外の場所には置かせない。
            if (document.Descendants().Any(e => e.Name.Namespace == xenc))
            {
                return "暗号化アサーションの外に暗号化の要素がある";
            }
        }
        else if (document.Descendants(saml + "EncryptedAssertion").Any())
        {
            return "暗号化されたアサーションは受け付けない";
        }

        if (document.Descendants(saml + "Assertion").Count() != 1 || document.Root.Elements(saml + "Assertion").Count() != 1)
        {
            return "アサーションが応答の直下にちょうど 1 つではない";
        }

        return null;
    }

    private const string XmlEncNamespace = "http://www.w3.org/2001/04/xmlenc#";

    // 受け付ける本文の暗号（AES の CBC・GCM）。
    private static readonly string[] DataEncryptionAlgorithms =
    [
        "http://www.w3.org/2001/04/xmlenc#aes128-cbc", "http://www.w3.org/2001/04/xmlenc#aes192-cbc", "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
        "http://www.w3.org/2009/xmlenc11#aes128-gcm", "http://www.w3.org/2009/xmlenc11#aes192-gcm", "http://www.w3.org/2009/xmlenc11#aes256-gcm"
    ];

    // 受け付ける鍵の暗号（RSA-OAEP だけ。RSA 1.5 はパディングの判定を悪用されるため受け付けない）。
    private static readonly string[] KeyEncryptionAlgorithms =
    [
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "http://www.w3.org/2009/xmlenc11#rsa-oaep"
    ];

    // 暗号化アサーションの形を、復号の前に確かめる。復号の部品に、文書の外や別の場所を参照させない。
    private static string? CheckEncrypted(XDocument document)
    {
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
        XNamespace xenc = XmlEncNamespace;
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        var containers = document.Root!.Elements(saml + "EncryptedAssertion").ToList();
        if (containers.Count != 1 || document.Descendants(saml + "EncryptedAssertion").Count() != 1 || document.Descendants(saml + "Assertion").Any())
        {
            return "暗号化アサーションが応答の直下にちょうど 1 つではない";
        }

        var container = containers[0];
        var data = document.Descendants(xenc + "EncryptedData").ToList();
        var keys = document.Descendants(xenc + "EncryptedKey").ToList();
        if (data.Count != 1 || data[0].Parent != container || keys.Count != 1 || keys[0].Parent?.Name != ds + "KeyInfo" || keys[0].Parent!.Parent != data[0])
        {
            return "暗号化の要素の配置が想定と違う";
        }

        if (document.Descendants(xenc + "CipherReference").Any() || document.Descendants(ds + "RetrievalMethod").Any()
            || container.Descendants().Any(e => e.Name.LocalName == "Transforms"))
        {
            return "暗号化の要素が別の場所を参照している";
        }

        if (!DataEncryptionAlgorithms.Contains((string?)data[0].Element(xenc + "EncryptionMethod")?.Attribute("Algorithm"))
            || !KeyEncryptionAlgorithms.Contains((string?)keys[0].Element(xenc + "EncryptionMethod")?.Attribute("Algorithm")))
        {
            return "受け付けない暗号の方式";
        }

        return null;
    }

    // 復号した後の XML。アサーションは全体でちょうど 1 つで、応答の直下か、応答の直下の EncryptedAssertion の直下にあること。
    public static string? CheckDecrypted(string xml)
    {
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
        var root = XDocument.Parse(xml).Root!;
        var assertions = root.Descendants(saml + "Assertion").ToList();
        return assertions.Count == 1 && (assertions[0].Parent == root
            || (assertions[0].Parent?.Name == saml + "EncryptedAssertion" && assertions[0].Parent!.Parent == root))
            ? null
            : "復号した後のアサーションがちょうど 1 つではない";
    }

    // LogoutRequest を受け付ける新しさ（IssueInstant からの経過）。これより古い要求は拒否する。
    public static readonly TimeSpan LogoutRequestMaxAge = TimeSpan.FromMinutes(5);

    private static XDocument? Parse(string xml)
    {
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 100_000
            });
            return XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException)
        {
            return null;
        }
    }

    // POST の LogoutRequest の、署名の検証の前の確認。署名はルートの直下の 1 つだけ（署名の巻き付けの入口を塞ぐ）。
    public static string? CheckLogoutPost(string encoded)
    {
        string xml;
        try
        {
            xml = new System.Text.UTF8Encoding(false, true).GetString(Convert.FromBase64String(encoded));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return "要求が Base64 の XML ではない";
        }

        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        var document = Parse(xml);
        if (document?.Root is null)
        {
            return "XML として読めない（DTD の禁止を含む）";
        }

        return document.Descendants(ds + "Signature").Count() == 1 && document.Root.Elements(ds + "Signature").Count() == 1
            ? null
            : "署名がルートの直下にちょうど 1 つではない";
    }

    // 署名を検証した後の LogoutRequest から、事実を取り出す。
    public static (SamlLogoutFacts? Facts, string? Failure) ReadLogout(string xml)
    {
        XNamespace samlp = "urn:oasis:names:tc:SAML:2.0:protocol";
        XNamespace saml = "urn:oasis:names:tc:SAML:2.0:assertion";
        var root = Parse(xml)?.Root;
        if (root?.Name != samlp + "LogoutRequest")
        {
            return (null, "ルート要素が LogoutRequest ではない");
        }

        var names = root.Elements(saml + "NameID").ToList();
        if (names.Count != 1 || names[0].Value.Length == 0 || root.Elements(saml + "EncryptedID").Any())
        {
            return (null, "NameID がちょうど 1 つではない（暗号化した識別子は扱わない）");
        }

        var id = (string?)root.Attribute("ID");
        if (string.IsNullOrEmpty(id) || id.Length > 256)
        {
            return (null, "要求の ID がない、または長すぎる");
        }

        if (!TryUtc((string?)root.Attribute("IssueInstant"), out var issued))
        {
            return (null, "IssueInstant がない、または読めない");
        }

        var expiresValue = (string?)root.Attribute("NotOnOrAfter");
        DateTime? expires = null;
        if (expiresValue is not null)
        {
            if (!TryUtc(expiresValue, out var parsed))
            {
                return (null, "NotOnOrAfter が読めない");
            }

            expires = parsed;
        }

        return (new SamlLogoutFacts(id, (string?)root.Attribute("Destination"), issued, expires, names[0].Value), null);
    }

    private static bool TryUtc(string? value, out DateTime utc)
    {
        var parsed = DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var result);
        utc = result.UtcDateTime;
        return parsed;
    }

    // LogoutRequest の宛先と新しさ。問題がなければ null。
    public static string? CheckLogout(SamlLogoutFacts facts, string sloUrl, TimeSpan clockSkew, DateTime nowUtc)
    {
        if (facts.Destination != sloUrl)
        {
            return "宛先（Destination）が SLO の URL と違う";
        }

        if (facts.IssueInstant > nowUtc + clockSkew || nowUtc >= facts.IssueInstant + LogoutRequestMaxAge + clockSkew)
        {
            return "発行時刻（IssueInstant）が古い、または未来";
        }

        return facts.NotOnOrAfter is { } expires && nowUtc >= expires + clockSkew ? "要求の有効期限が切れている" : null;
    }

    // IdP のメタデータから、SLO の応答の送り先（HTTP-Redirect の ResponseLocation、なければ Location）。なければ null。
    public static string? ParseSingleLogoutUrl(string xml, string expectedEntityId)
    {
        XDocument document;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4_000_000
            });
            document = XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException)
        {
            return null;
        }

        XNamespace md = "urn:oasis:names:tc:SAML:2.0:metadata";
        var service = document.Descendants(md + "EntityDescriptor").FirstOrDefault(e => (string?)e.Attribute("entityID") == expectedEntityId)?
            .Elements(md + "IDPSSODescriptor").FirstOrDefault()?.Elements(md + "SingleLogoutService")
            .FirstOrDefault(s => (string?)s.Attribute("Binding") == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect");
        var url = (string?)service?.Attribute("ResponseLocation") ?? (string?)service?.Attribute("Location");
        return string.IsNullOrWhiteSpace(url) ? null : url;
    }

    // IdP のメタデータから、SSO の URL（HTTP-Redirect）と署名用の証明書（DER）を取り出す。EntityID が違うメタデータは受け付けない。
    public static (string? SsoUrl, IReadOnlyList<byte[]> Certificates, string? Failure) ParseMetadata(string xml, string expectedEntityId)
    {
        XDocument document;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4_000_000
            });
            document = XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException)
        {
            return (null, [], "メタデータが XML として読めない");
        }

        XNamespace md = "urn:oasis:names:tc:SAML:2.0:metadata";
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        var entities = document.Root?.Name == md + "EntityDescriptor" ? [document.Root]
            : document.Root?.Name == md + "EntitiesDescriptor" ? document.Root.Elements(md + "EntityDescriptor").ToList() : [];
        var entity = entities.FirstOrDefault(e => (string?)e.Attribute("entityID") == expectedEntityId);
        if (entity is null)
        {
            return (null, [], "メタデータに IdP の EntityID がない");
        }

        var idp = entity.Elements(md + "IDPSSODescriptor").FirstOrDefault();
        if (idp is null)
        {
            return (null, [], "メタデータに IDPSSODescriptor がない");
        }

        var sso = idp.Elements(md + "SingleSignOnService")
            .Where(s => (string?)s.Attribute("Binding") == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")
            .Select(s => (string?)s.Attribute("Location")).FirstOrDefault(l => !string.IsNullOrWhiteSpace(l));
        if (sso is null)
        {
            return (null, [], "メタデータに HTTP-Redirect の SingleSignOnService がない");
        }

        // use が signing または未指定の鍵だけを署名の検証に使う（encryption は使わない）。
        var certificates = new List<byte[]>();
        foreach (var key in idp.Elements(md + "KeyDescriptor").Where(k => (string?)k.Attribute("use") is null or "signing"))
        {
            foreach (var certificate in key.Descendants(ds + "X509Certificate"))
            {
                try
                {
                    certificates.Add(Convert.FromBase64String(certificate.Value.Trim()));
                }
                catch (FormatException)
                {
                    return (null, [], "メタデータの証明書が Base64 ではない");
                }
            }
        }

        return certificates.Count == 0 ? (null, [], "メタデータに署名用の証明書がない") : (sso, certificates, null);
    }

    // この SP のメタデータ。アサーションの署名を要求する。AuthnRequest の署名用と、復号用の公開証明書があれば載せる（#463）。
    public static string BuildSpMetadata(string entityId, string acsUrl, byte[]? signingCertificate = null, IReadOnlyList<byte[]>? encryptionCertificates = null,
        bool signsAuthnRequest = false, string? sloUrl = null)
    {
        XNamespace md = "urn:oasis:names:tc:SAML:2.0:metadata";
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        XElement Key(string use, byte[] certificate) => new(md + "KeyDescriptor", new XAttribute("use", use),
            new XElement(ds + "KeyInfo", new XElement(ds + "X509Data", new XElement(ds + "X509Certificate", Convert.ToBase64String(certificate)))));
        return new XElement(md + "EntityDescriptor", new XAttribute("entityID", entityId),
            new XElement(md + "SPSSODescriptor",
                new XAttribute("AuthnRequestsSigned", signsAuthnRequest ? "true" : "false"), new XAttribute("WantAssertionsSigned", "true"),
                new XAttribute("protocolSupportEnumeration", "urn:oasis:names:tc:SAML:2.0:protocol"),
                signingCertificate is null ? null : Key("signing", signingCertificate),
                (encryptionCertificates ?? []).Select(certificate => Key("encryption", certificate)),
                sloUrl is null ? null : new[] { "HTTP-Redirect", "HTTP-POST" }.Select(binding => new XElement(md + "SingleLogoutService",
                    new XAttribute("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:" + binding), new XAttribute("Location", sloUrl))),
                new XElement(md + "AssertionConsumerService", new XAttribute("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"),
                    new XAttribute("Location", acsUrl), new XAttribute("index", "0"), new XAttribute("isDefault", "true"))))
            .ToString(SaveOptions.DisableFormatting);
    }
}
