using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 追加の IdP（IdentityProviders）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 起動時に厳密に確かめる。各要素の Oidc・Saml の中身は、単一の Oidc・Saml と同じ検査（DisplayName だけは要素側に書く）を使う。値はメッセージに含めない。
/// </summary>
public static class IdentityProvidersConfigCheck
{
    private static readonly string[] ElementKeys = ["Id", "DisplayName", "Protocol", "Oidc", "Saml"];

    public static void Validate(IConfiguration general)
    {
        var section = general.GetSection("IdentityProviders");
        var problems = new List<string>();
        if (section.Value is { Length: > 0 })
        {
            problems.Add("IdentityProviders は配列（要素ごとに Id・DisplayName・Protocol と Oidc または Saml）で指定してください。");
        }

        foreach (var element in section.GetChildren())
        {
            var label = $"IdentityProviders[{element.Key}]";
            if (!int.TryParse(element.Key, out _) || element.Value is { Length: > 0 })
            {
                problems.Add($"{label} は配列の要素（オブジェクト）で指定してください。");
                continue;
            }

            foreach (var child in element.GetChildren())
            {
                if (!ElementKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase))
                {
                    problems.Add($"{label}:{child.Key} は未知の項目です（Id・DisplayName・Protocol・Oidc・Saml）。");
                }
            }

            var id = element["Id"];
            var name = id is { Length: > 0 } ? $"IdentityProviders[{id}]" : label;
            problems.AddRange(OidcConfigCheck.Problems(element.GetSection("Oidc"), name + ":Oidc", false));
            problems.AddRange(SamlConfigCheck.Problems(element.GetSection("Saml"), name + ":Saml", false));
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("IdentityProviders の設定が不正です（黙って無視すると意図と違う動作になるため起動しません）: " + string.Join(" ", problems));
        }
    }
}
