using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// ID／パスワードモード（PasswordLogin）とその LDAP（PasswordLogin:Ldap）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 試行制限や LDAP の接続先が既定値のまま動く事故を防ぐ目的で、起動時に厳密に確かめる。2 段階目（PasswordLogin:Totp）の中身は TotpConfigCheck が見る。値そのものはメッセージに含めない。
/// </summary>
public static class PasswordLoginConfigCheck
{
    internal static readonly IReadOnlyDictionary<string, ConfigKind> Keys = ConfigShape.Keys(
        ("Provider", ConfigKind.Text), ("LoginIdPattern", ConfigKind.Text), ("MaxAttemptsPerIp", ConfigKind.Int),
        ("MaxAttemptsPerLoginIdAndIp", ConfigKind.Int), ("MaxAttemptsPerLoginId", ConfigKind.Int),
        ("Ldap", ConfigKind.Section), ("AdditionalLdap", ConfigKind.Section), ("Totp", ConfigKind.Section));

    internal static readonly IReadOnlyDictionary<string, ConfigKind> LdapKeys = ConfigShape.Keys(
        ("LdapSearchRoot", ConfigKind.Text), ("DsProvider", ConfigKind.Text), ("LdapSearchProperty", ConfigKind.Text), ("LdapSearchPattern", ConfigKind.Text),
        ("LdapSyncUser", ConfigKind.Text), ("LdapSyncPassword", ConfigKind.Text), ("LdapLoginPattern", ConfigKind.Text),
        ("LdapAuthenticationType", ConfigKind.Text), ("NetBiosDomainName", ConfigKind.Text), ("CaCertificatePath", ConfigKind.Text),
        ("TimeoutSeconds", ConfigKind.Int));

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        var section = general.GetSection("PasswordLogin");
        ConfigShape.Check(section, Keys, problems);
        ConfigShape.Check(section.GetSection("Ldap"), LdapKeys, problems);
        // AdditionalLdap は、Ldap と同じ形のオブジェクトの配列。
        foreach (var entry in section.GetSection("AdditionalLdap").GetChildren())
        {
            if (!int.TryParse(entry.Key, out var index) || index < 0 || entry.Value is { Length: > 0 })
            {
                problems.Add("PasswordLogin:AdditionalLdap はオブジェクトの配列で指定してください（環境変数では AdditionalLdap__0__LdapSearchRoot の形式）。");
                break;
            }

            ConfigShape.Check(entry, LdapKeys, problems);
        }
        ConfigShape.Throw("PasswordLogin", problems);
    }
}
