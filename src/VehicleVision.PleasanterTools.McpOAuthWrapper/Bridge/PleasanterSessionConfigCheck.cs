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
        ("AllowInternalHttp", ConfigKind.Bool), ("TimeoutSeconds", ConfigKind.Int), ("AllowCreateApiKey", ConfigKind.Bool));

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        ConfigShape.Check(general.GetSection("PleasanterSession"), Keys, problems);
        ConfigShape.Throw("PleasanterSession", problems);
    }
}
