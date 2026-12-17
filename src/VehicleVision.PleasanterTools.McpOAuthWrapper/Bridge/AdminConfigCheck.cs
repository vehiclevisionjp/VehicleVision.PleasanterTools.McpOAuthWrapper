using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 管理画面（Admin）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 管理者の許可の範囲が既定値のまま動く事故を防ぐ目的で、起動時に厳密に確かめる。Admin:AccessRules の中身は AccessRulesConfigCheck が見る。値そのものはメッセージに含めない。
/// </summary>
public static class AdminConfigCheck
{
    internal static readonly IReadOnlyDictionary<string, ConfigKind> Keys = ConfigShape.Keys(
        ("Enabled", ConfigKind.Bool), ("AllowedUserIds", ConfigKind.IntList), ("IncludeTenantManagers", ConfigKind.Bool),
        ("ExcludeTenantManagers", ConfigKind.Bool), ("EnableConnectorExport", ConfigKind.Bool), ("AccessRules", ConfigKind.Section));

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        ConfigShape.Check(general.GetSection("Admin"), Keys, problems);
        ConfigShape.Throw("Admin", problems);
    }
}