using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 許可・拒否リストの設定の生の値の検査。設定の結合は、数値でない値や綴りの違う項目を黙って捨てるため、
/// 拒否の一覧が無効になる（全員を通す方向へ倒れる）事故を防ぐ目的で、起動時に厳密に確かめる。値そのものはメッセージに含めない。
/// </summary>
public static class AccessRulesConfigCheck
{
    private static readonly string[] TopKeys = ["Allow", "Deny", "MaxGroupDepth", "MaxGroupCount", "CacheSeconds"];
    private static readonly string[] ListKeys = ["TenantIds", "DeptIds", "GroupIds", "UserIds"];

    public static void Validate(IConfiguration general)
    {
        var section = general.GetSection("AccessRules");
        var problems = new List<string>();
        foreach (var child in section.GetChildren())
        {
            if (!TopKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase))
            {
                problems.Add($"AccessRules:{child.Key} は未知の項目です。");
                continue;
            }

            if (child.Key.Equals("Allow", StringComparison.OrdinalIgnoreCase) || child.Key.Equals("Deny", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var list in child.GetChildren())
                {
                    if (!ListKeys.Contains(list.Key, StringComparer.OrdinalIgnoreCase))
                    {
                        problems.Add($"AccessRules:{child.Key}:{list.Key} は未知の項目です（TenantIds・DeptIds・GroupIds・UserIds）。");
                        continue;
                    }

                    var index = 0;
                    foreach (var item in list.GetChildren())
                    {
                        if (!int.TryParse(item.Value, out var id) || id <= 0)
                        {
                            problems.Add($"AccessRules:{child.Key}:{list.Key} の {index} 番目が正の整数ではありません。");
                        }

                        index++;
                    }

                    if (list.Value is { Length: > 0 })
                    {
                        problems.Add($"AccessRules:{child.Key}:{list.Key} は配列で指定してください。");
                    }
                }
            }
            else if (!int.TryParse(child.Value, out _))
            {
                problems.Add($"AccessRules:{child.Key} が整数ではありません。");
            }
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("AccessRules の設定が不正です（黙って無視すると拒否が効かなくなるため起動しません）: " + string.Join(" ", problems));
        }
    }
}
