using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// IdP の属性による許可・拒否の 1 件分の規則（#242）。Values（属性の値との完全一致）か EmailDomains（メールの @ より後ろとの完全一致）の
// どちらか一方だけを指定する。1 つの許可（拒否）の一覧に、同じ属性の規則を 2 つ並べることはできない（値を 1 つにまとめる）。
public sealed class IdpAttributeRule
{
    // 属性（OIDC は ID トークンのクレーム、SAML はアサーションの Attribute の Name）。
    // EmailDomains の規則では、OIDC は省略すると email。SAML は必須（IdP ごとに名前が違うため）。
    public string Attribute { get; set; } = "";
    // 属性の値の一覧。どれか 1 つが一致すれば当てはまる（属性が複数の値を持つときは、持つ値のどれか 1 つが一致すればよい）。既定は大文字小文字を区別する。
    public List<string> Values { get; set; } = [];
    // メールアドレスの @ より後ろ（ドメイン）の一覧。接尾辞の一致ではなく完全一致（evil-example.com は example.com に一致しない）。ドメインは大文字小文字を区別しない。
    public List<string> EmailDomains { get; set; } = [];
    // Values の比較で大文字小文字を区別しない。既定 false。
    public bool CaseInsensitive { get; set; }

    internal string EffectiveAttribute(string? defaultEmailAttribute) => Attribute.Length > 0 ? Attribute : EmailDomains.Count > 0 ? defaultEmailAttribute ?? "" : "";

    internal bool Matches(Func<string, IReadOnlyList<string>> lookup, string? defaultEmailAttribute)
    {
        var values = lookup(EffectiveAttribute(defaultEmailAttribute));
        if (EmailDomains.Count > 0)
        {
            return values.Any(value => EmailDomain(value) is { } domain && EmailDomains.Contains(domain, StringComparer.OrdinalIgnoreCase));
        }

        var comparison = CaseInsensitive ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return values.Any(value => Values.Contains(value, StringComparer.FromComparison(comparison)));
    }

    // user@example.com → example.com。@ がちょうど 1 つで、前後が空でないときだけ。それ以外は値として使わない。
    internal static string? EmailDomain(string value)
    {
        var at = value.IndexOf('@');
        return at > 0 && at == value.LastIndexOf('@') && at < value.Length - 1 ? value[(at + 1)..] : null;
    }
}

/// <summary>評価の結果。理由の分類は監査ログ用の固定の値で、属性の名前・値・規則の番号は含めない。</summary>
public enum IdpAttributeVerdict
{
    Allowed,
    Denied,
    NotAllowed
}

// IdP の属性による許可・拒否（#242）。OIDC は検証済みの ID トークンのクレーム、SAML は署名検証済みのアサーションの属性だけが対象
// （LDAP の属性は範囲外）。拒否が許可に勝ち、許可が空なら拒否以外は通し、どちらも空なら何もしない（既定は現状と同じ）。
// 既存の ID による許可・拒否（ConnectionAccess）とは別で、両方を通った人だけが通る。
public sealed partial class IdpAttributeAccessOptions
{
    public const string DeniedReason = "idp_attribute_denied";
    public const string NotAllowedReason = "idp_attribute_not_allowed";

    // 1 つでも指定があれば、どれかに当てはまる人だけ通す。
    public List<IdpAttributeRule> Allow { get; set; } = [];
    // どれかに当てはまる人は通さない。許可より優先する。
    public List<IdpAttributeRule> Deny { get; set; } = [];

    internal bool HasRules => Allow.Count > 0 || Deny.Count > 0;

    // 属性が応答に無い（lookup が空の一覧を返す）とき、拒否の規則には当てはまらない。許可の規則があるなら当てはまらないので通さない。
    internal IdpAttributeVerdict Evaluate(Func<string, IReadOnlyList<string>> lookup, string? defaultEmailAttribute)
        => Evaluate(lookup, lookup, defaultEmailAttribute);

    // 拒否と許可で、値の読み方を分けられる。OIDC のメールは、許可には確認済みの値だけを使い、拒否には未確認の値も使う
    // （未確認のメールで許可を得させない。拒否の規則を、メールが未確認であることですり抜けさせない）。
    internal IdpAttributeVerdict Evaluate(Func<string, IReadOnlyList<string>> denyLookup, Func<string, IReadOnlyList<string>> allowLookup, string? defaultEmailAttribute)
    {
        if (Deny.Any(rule => rule.Matches(denyLookup, defaultEmailAttribute)))
        {
            return IdpAttributeVerdict.Denied;
        }

        return Allow.Count > 0 && !Allow.Any(rule => rule.Matches(allowLookup, defaultEmailAttribute)) ? IdpAttributeVerdict.NotAllowed : IdpAttributeVerdict.Allowed;
    }

    internal static string? Reason(IdpAttributeVerdict verdict) => verdict switch
    {
        IdpAttributeVerdict.Denied => DeniedReason,
        IdpAttributeVerdict.NotAllowed => NotAllowedReason,
        _ => null
    };

    private const int MaxRules = 100;
    private const int MaxEntries = 1000;
    private const int MaxLength = 1024;

    [GeneratedRegex(@"^[^\s@]{1,253}$", RegexOptions.CultureInvariant)]
    private static partial Regex Domain();

    // attributeName は、プロトコルごとの属性名の書式。defaultEmailAttribute は EmailDomains の規則で Attribute を省略したときの属性（SAML は null で必須）。
    internal void Validate(string prefix, Regex attributeName, string? defaultEmailAttribute)
    {
        CheckList(Allow, prefix + ":Allow", attributeName, defaultEmailAttribute);
        CheckList(Deny, prefix + ":Deny", attributeName, defaultEmailAttribute);
    }

    private static void CheckList(List<IdpAttributeRule> rules, string label, Regex attributeName, string? defaultEmailAttribute)
    {
        if (rules.Count > MaxRules)
        {
            throw new InvalidOperationException($"{label} の規則が多すぎます（{MaxRules} 件まで）。");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i] ?? throw new InvalidOperationException($"{label}[{i}] が空です。");
            var name = $"{label}[{i}]";
            var effective = rule.EffectiveAttribute(defaultEmailAttribute);
            if (effective.Length == 0)
            {
                throw new InvalidOperationException($"{name}:Attribute（属性の名前）を指定してください。");
            }

            if (!attributeName.IsMatch(effective))
            {
                throw new InvalidOperationException($"{name}:Attribute に使えない文字があります。");
            }

            if (rule.Values.Count > 0 == rule.EmailDomains.Count > 0)
            {
                throw new InvalidOperationException($"{name} には、Values（値の一覧）か EmailDomains（メールのドメインの一覧）のどちらか一方だけを、1 件以上指定してください。");
            }

            if (rule.Values.Count > MaxEntries || rule.EmailDomains.Count > MaxEntries)
            {
                throw new InvalidOperationException($"{name} の値が多すぎます（{MaxEntries} 件まで）。");
            }

            if (rule.Values.Any(v => string.IsNullOrWhiteSpace(v) || v.Length > MaxLength || v.Any(char.IsControl)))
            {
                throw new InvalidOperationException($"{name}:Values に、空の値・{MaxLength} 文字を超える値・制御文字を含む値は指定できません。");
            }

            if (rule.EmailDomains.Any(d => d is null || !Domain().IsMatch(d) || d.Any(char.IsControl)))
            {
                throw new InvalidOperationException($"{name}:EmailDomains には、@ を含めないドメイン（例 example.com）を指定してください。空の値は指定できません。");
            }

            if (!seen.Add(effective))
            {
                throw new InvalidOperationException($"{label} に同じ属性の規則が複数あります（{name}）。1 つにまとめてください。");
            }
        }
    }
}

/// <summary>
/// AttributeAccess の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨て、規則が効かないまま起動してしまうため、
/// 起動時に厳密に確かめる。LDAP の属性による許可・拒否は範囲外で、LDAP 向けに書かれていれば拒否する。値はメッセージに含めない。
/// </summary>
public static class IdpAttributeAccessConfigCheck
{
    private static readonly string[] RuleKeys = ["Attribute", "Values", "EmailDomains", "CaseInsensitive"];
    private static readonly string[] ListKeys = ["Allow", "Deny"];

    // 起動時に 1 回。LDAP（ID／パスワードモード）や、IdP ごとの設定の外に書かれた AttributeAccess を拒否する。
    public static void ValidateScope(IConfiguration general)
    {
        string[] misplaced = ["AttributeAccess", "PasswordLogin:AttributeAccess", "PasswordLogin:Ldap:AttributeAccess"];
        var found = misplaced.Where(path => general.GetSection(path).Exists()).ToList();
        if (found.Count > 0)
        {
            throw new InvalidOperationException("AttributeAccess は Oidc・Saml・IdentityProviders の各要素の中にだけ書けます（IdP の署名検証済みの属性が対象です）。"
                + "LDAP の属性による許可・拒否は範囲外のため、PasswordLogin には指定できません。場所: " + string.Join("、", found));
        }
    }

    // section は Oidc・Saml の設定の節。label は項目の道筋（例 Oidc、IdentityProviders[Id]:Saml）。
    internal static IEnumerable<string> Problems(IConfigurationSection section, string label)
    {
        var access = section.GetChildren().FirstOrDefault(c => c.Key.Equals("AttributeAccess", StringComparison.OrdinalIgnoreCase));
        if (access is null)
        {
            yield break;
        }

        label += ":AttributeAccess";
        if (access.Value is { Length: > 0 })
        {
            yield return $"{label} はオブジェクト（Allow・Deny）で指定してください。";
            yield break;
        }

        foreach (var list in access.GetChildren())
        {
            if (!ListKeys.Contains(list.Key, StringComparer.OrdinalIgnoreCase))
            {
                yield return $"{label}:{list.Key} は未知の項目です（Allow・Deny）。";
                continue;
            }

            if (list.Value is { Length: > 0 })
            {
                yield return $"{label}:{list.Key} は配列で指定してください。";
                continue;
            }

            foreach (var rule in list.GetChildren())
            {
                var name = $"{label}:{list.Key}[{rule.Key}]";
                if (!int.TryParse(rule.Key, out _) || rule.Value is { Length: > 0 })
                {
                    yield return $"{name} は配列の要素（オブジェクト）で指定してください。";
                    continue;
                }

                foreach (var item in rule.GetChildren())
                {
                    if (!RuleKeys.Contains(item.Key, StringComparer.OrdinalIgnoreCase))
                    {
                        yield return $"{name}:{item.Key} は未知の項目です（Attribute・Values・EmailDomains・CaseInsensitive）。";
                    }
                    else if (item.Key.Equals("CaseInsensitive", StringComparison.OrdinalIgnoreCase) && !bool.TryParse(item.Value, out _))
                    {
                        yield return $"{name}:CaseInsensitive が true または false ではありません。";
                    }
                    else if ((item.Key.Equals("Values", StringComparison.OrdinalIgnoreCase) || item.Key.Equals("EmailDomains", StringComparison.OrdinalIgnoreCase))
                        && item.Value is { Length: > 0 })
                    {
                        yield return $"{name}:{item.Key} は配列で指定してください。";
                    }
                    else if (item.Key.Equals("Attribute", StringComparison.OrdinalIgnoreCase) && item.Value is null && item.GetChildren().Any())
                    {
                        yield return $"{name}:Attribute は文字列で指定してください。";
                    }
                }
            }
        }
    }
}
