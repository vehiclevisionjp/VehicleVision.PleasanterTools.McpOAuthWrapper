using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// SAML 連携（Saml）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 制限が既定値（緩い側）へ倒れる事故を防ぐ目的で、起動時に厳密に確かめる。値そのものはメッセージに含めない。
/// </summary>
public static class SamlConfigCheck
{
    private static readonly string[] TopKeys = ["EntityId", "IdpEntityId", "SingleSignOnUrl", "SigningCertificatePaths", "IdpMetadataUrl", "MatchAttribute",
        "Match", "DisplayName", "ClockSkewSeconds", "TimeoutSeconds", "AutomaticRefreshMinutes", "MinimumRefreshMinutes", "CaCertificatePath", "ForceReauthentication"];
    private static readonly string[] MatchKeys = ["Column", "CaseInsensitive", "StripEmailDomain"];
    private static readonly string[] IntKeys = ["ClockSkewSeconds", "TimeoutSeconds", "AutomaticRefreshMinutes", "MinimumRefreshMinutes"];

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        foreach (var child in general.GetSection("Saml").GetChildren())
        {
            if (!TopKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase))
            {
                problems.Add($"Saml:{child.Key} は未知の項目です。");
            }
            else if (child.Key.Equals("Match", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var item in child.GetChildren())
                {
                    if (!MatchKeys.Contains(item.Key, StringComparer.OrdinalIgnoreCase))
                    {
                        problems.Add($"Saml:Match:{item.Key} は未知の項目です（Column・CaseInsensitive・StripEmailDomain）。");
                    }
                    else if (!item.Key.Equals("Column", StringComparison.OrdinalIgnoreCase) && !bool.TryParse(item.Value, out _))
                    {
                        problems.Add($"Saml:Match:{item.Key} が true または false ではありません。");
                    }
                }
            }
            else if (child.Key.Equals("ForceReauthentication", StringComparison.OrdinalIgnoreCase) && !bool.TryParse(child.Value, out _))
            {
                problems.Add("Saml:ForceReauthentication が true または false ではありません。");
            }
            else if (IntKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase) && !int.TryParse(child.Value, out _))
            {
                problems.Add($"Saml:{child.Key} が整数ではありません。");
            }
            else if (child.Key.Equals("SigningCertificatePaths", StringComparison.OrdinalIgnoreCase) && child.Value is { Length: > 0 })
            {
                problems.Add("Saml:SigningCertificatePaths は配列で指定してください。");
            }
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("Saml の設定が不正です（黙って無視すると意図と違う動作になるため起動しません）: " + string.Join(" ", problems));
        }
    }
}
