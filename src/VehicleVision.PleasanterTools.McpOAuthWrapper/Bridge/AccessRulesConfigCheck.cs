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
        var problems = new List<string>();
        ValidateSection(general.GetSection("ConnectionAccess"), extended: false, problems);
        ValidateSection(general.GetSection("Admin:AccessRules"), extended: true, problems);
        var toolSets = general.GetSection("ToolSets");
        if (toolSets.Value is { Length: > 0 })
        {
            problems.Add("ToolSets は配列で指定してください。");
        }
        foreach (var set in toolSets.GetChildren())
        {
            if (!IsIndex(set.Key) || set.Value is not null)
            {
                problems.Add($"{set.Path} は配列内の設定オブジェクトで指定してください。");
                continue;
            }
            foreach (var child in set.GetChildren())
            {
                if (child.Key.Equals("AccessRules", StringComparison.OrdinalIgnoreCase))
                {
                    ValidateSection(child, extended: true, problems);
                }
                else if (!child.Key.Equals("Tools", StringComparison.OrdinalIgnoreCase)
                    || child.Value is { Length: > 0 } || child.GetChildren().Any(item => !IsIndex(item.Key)
                        || string.IsNullOrWhiteSpace(item.Value) || item.GetChildren().Any()))
                {
                    problems.Add($"{child.Path} の設定が不正です。");
                }
            }
        }
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("許可・拒否リストの設定が不正です。 " + string.Join(" ", problems));
        }
    }

    private static bool IsIndex(string key) => int.TryParse(key, out var index) && index >= 0;

    private static void ValidateSection(IConfigurationSection section, bool extended, List<string> problems)
    {
        if (section.Value is not null)
        {
            problems.Add($"{section.Path} は設定オブジェクトで指定してください。");
        }
        foreach (var child in section.GetChildren())
        {
            if (!TopKeys.Contains(child.Key, StringComparer.OrdinalIgnoreCase)
                || extended && child.Key.Equals("CacheSeconds", StringComparison.OrdinalIgnoreCase))
            {
                problems.Add($"{child.Path} は未知の項目です。");
                continue;
            }

            if (child.Key.Equals("Allow", StringComparison.OrdinalIgnoreCase) || child.Key.Equals("Deny", StringComparison.OrdinalIgnoreCase))
            {
                if (child.Value is not null)
                {
                    problems.Add($"{child.Path} は設定オブジェクトで指定してください。");
                }
                foreach (var list in child.GetChildren())
                {
                    if (list.Key.Equals("TenantManagers", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!bool.TryParse(list.Value, out var enabled) || list.GetChildren().Any() || enabled && !extended)
                        {
                            problems.Add($"{list.Path} の値が無効です。");
                        }
                        continue;
                    }

                    if (!ListKeys.Contains(list.Key, StringComparer.OrdinalIgnoreCase)
                        && !(list.Key.Equals("GroupManagerIds", StringComparison.OrdinalIgnoreCase)
                            && (extended || !list.GetChildren().Any() && string.IsNullOrEmpty(list.Value))))
                    {
                        problems.Add($"{list.Path} は未知の項目です。");
                        continue;
                    }

                    var index = 0;
                    foreach (var item in list.GetChildren())
                    {
                        if (!IsIndex(item.Key) || !int.TryParse(item.Value, out var id) || id <= 0 || item.GetChildren().Any())
                        {
                            problems.Add($"{list.Path} の {index} 番目が正の整数ではありません。");
                        }

                        index++;
                    }

                    if (list.Value is { Length: > 0 })
                    {
                        problems.Add($"{list.Path} は配列で指定してください。");
                    }
                }
            }
            else if (!int.TryParse(child.Value, out _) || child.GetChildren().Any())
            {
                problems.Add($"{child.Path} が整数ではありません。");
            }
        }

    }
}
