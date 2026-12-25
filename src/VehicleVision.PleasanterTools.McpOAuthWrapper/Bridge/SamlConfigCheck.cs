using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// SAML 連携（Saml）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 制限が既定値（緩い側）へ倒れる事故を防ぐ目的で、起動時に厳密に確かめる。値そのものはメッセージに含めない。
/// </summary>
public static class SamlConfigCheck
{
    private static readonly string[] TopKeys = ["EntityId", "IdpEntityId", "SingleSignOnUrl", "SigningCertificatePaths", "IdpMetadataUrl", "MatchAttribute",
        "Match", "UserMappings", "AttributeAccess", "DisplayName", "ClockSkewSeconds", "TimeoutSeconds", "AutomaticRefreshMinutes", "MinimumRefreshMinutes", "CaCertificatePath", "ForceReauthentication", "RequireRecentAuthentication", "ShowGuideForUnsolicitedResponse",
        "SingleLogout", "SingleLogoutUrl", "SignAuthnRequest", "SigningCertificatePath", "SigningCertificatePassword", "DecryptionCertificatePaths", "DecryptionCertificatePassword"];
    private static readonly string[] MatchKeys = ["Column", "CaseInsensitive", "StripEmailDomain", "ValuePrefix", "AllowSharedColumn"];
    private static readonly string[] IntKeys = ["ClockSkewSeconds", "TimeoutSeconds", "AutomaticRefreshMinutes", "MinimumRefreshMinutes"];

    public static void Validate(IConfiguration general)
    {
        var problems = Problems(general.GetSection("Saml"), "Saml", true);
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("Saml の設定が不正です（黙って無視すると意図と違う動作になるため起動しません）: " + string.Join(" ", problems));
        }
    }

    // label は、メッセージに出す項目の道筋（単一の設定は Saml、IdentityProviders の要素は IdentityProviders[Id]:Saml）。
    // 追加の IdP では、表示名を要素の DisplayName に書くため、ここの DisplayName は受け付けない（allowDisplayName=false）。
    internal static List<string> Problems(IConfigurationSection section, string label, bool allowDisplayName)
    {
        var problems = new List<string>(IdpAttributeAccessConfigCheck.Problems(section, label));
        foreach (var child in section.GetChildren())
        {
            if (!TopKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase)
                || (!allowDisplayName && child.Key.Equals("DisplayName", StringComparison.OrdinalIgnoreCase) && child.Value is { Length: > 0 }))
            {
                problems.Add($"{label}:{child.Key} は未知の項目です。");
            }
            else if (child.Key.Equals("Match", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var item in child.GetChildren())
                {
                    if (!MatchKeys.Contains(item.Key, StringComparer.OrdinalIgnoreCase))
                    {
                        problems.Add($"{label}:Match:{item.Key} は未知の項目です（Column・CaseInsensitive・StripEmailDomain・ValuePrefix・AllowSharedColumn）。");
                    }
                    else if (!item.Key.Equals("Column", StringComparison.OrdinalIgnoreCase) && !item.Key.Equals("ValuePrefix", StringComparison.OrdinalIgnoreCase)
                        && !bool.TryParse(item.Value, out _))
                    {
                        problems.Add($"{label}:Match:{item.Key} が true または false ではありません。");
                    }
                }
            }
            else if ((child.Key.Equals("ForceReauthentication", StringComparison.OrdinalIgnoreCase) || child.Key.Equals("RequireRecentAuthentication", StringComparison.OrdinalIgnoreCase)
                || child.Key.Equals("SignAuthnRequest", StringComparison.OrdinalIgnoreCase) || child.Key.Equals("ShowGuideForUnsolicitedResponse", StringComparison.OrdinalIgnoreCase)
                || child.Key.Equals("SingleLogout", StringComparison.OrdinalIgnoreCase))
                && !bool.TryParse(child.Value, out _))
            {
                problems.Add($"{label}:{child.Key} が true または false ではありません。");
            }
            else if (IntKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase) && !int.TryParse(child.Value, out _))
            {
                problems.Add($"{label}:{child.Key} が整数ではありません。");
            }
            else if ((child.Key.Equals("SigningCertificatePaths", StringComparison.OrdinalIgnoreCase)
                || child.Key.Equals("DecryptionCertificatePaths", StringComparison.OrdinalIgnoreCase)) && child.Value is { Length: > 0 })
            {
                problems.Add($"{label}:{child.Key} は配列で指定してください。");
            }
        }

        return problems;
    }
}
