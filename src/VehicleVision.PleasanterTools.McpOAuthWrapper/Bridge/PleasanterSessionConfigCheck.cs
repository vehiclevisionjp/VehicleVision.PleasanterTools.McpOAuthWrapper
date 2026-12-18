using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// Pleasanter ログイン再利用モード（PleasanterSession）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 既定値のまま動く事故を防ぐ目的で、起動時に厳密に確かめる。値そのものはメッセージに含めない。
/// </summary>
public static class PleasanterSessionConfigCheck
{
    internal static readonly IReadOnlyDictionary<string, ConfigKind> Keys = ConfigShape.Keys(
        ("CookieName", ConfigKind.Text), ("LoginPath", ConfigKind.Text), ("PublicUrl", ConfigKind.Text),
        ("AllowInternalHttp", ConfigKind.Bool), ("TimeoutSeconds", ConfigKind.Int), ("AllowCreateApiKey", ConfigKind.Bool),
        ("LoginPolicy", ConfigKind.Section), ("RequireTenantManager", ConfigKind.Bool), ("TenantManagerOrLoginPolicy", ConfigKind.Bool),
        ("PrivilegedTenantId", ConfigKind.Int), ("PrivilegedUsers", ConfigKind.List));

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        var settings = general.GetSection("PleasanterSession");
        ConfigShape.Check(settings, Keys, problems);
        if (problems.Count == 0)
        {
            if (settings.GetValue<bool>("RequireTenantManager") && settings.GetValue<bool>("TenantManagerOrLoginPolicy"))
            {
                problems.Add("RequireTenantManager と TenantManagerOrLoginPolicy は併用できません。");
            }

            if (settings.GetSection("PrivilegedUsers").GetChildren().Any()
                && (settings.GetValue<int>("PrivilegedTenantId") <= 0
                    || settings.GetSection("PrivilegedUsers").GetChildren().Any(entry => string.IsNullOrWhiteSpace(entry.Value))))
            {
                problems.Add("PrivilegedUsers には対象テナントと空欄でないログイン ID が必要です。");
            }
        }
        ConfigShape.Throw("PleasanterSession", problems);
        _ = settings.GetSection("LoginPolicy")
            .Get<VehicleVision.PleasanterTools.SessionLink.LoginPolicyRules>(o => o.ErrorOnUnknownConfiguration = true);
    }
}
