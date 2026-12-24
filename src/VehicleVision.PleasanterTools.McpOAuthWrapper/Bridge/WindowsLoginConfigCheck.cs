using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// Windows ログインモード（Windows）の設定の生の値の検査。設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、
/// 制限（許可ドメインなど）が既定値（緩い側）へ倒れる事故を防ぐ目的で、起動時に厳密に確かめる。値そのものはメッセージに含めない。
/// </summary>
public static class WindowsLoginConfigCheck
{
    private static readonly string[] Keys = ["DisplayName", "Provider", "LoginIdFormat", "AllowedDomains", "CaseInsensitive", "LoginIdAliases", "Totp"];
    private static readonly string[] TotpKeys = ["Enabled", "AllowUnregistered"];

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        foreach (var child in general.GetSection("Windows").GetChildren())
        {
            if (!Keys.Contains(child.Key, StringComparer.OrdinalIgnoreCase))
            {
                problems.Add($"Windows:{child.Key} は未知の項目です。");
            }
            else if (child.Key.Equals("Totp", StringComparison.OrdinalIgnoreCase))
            {
                if (child.Value is { Length: > 0 })
                {
                    problems.Add("Windows:Totp はオブジェクトで指定してください。");
                }

                foreach (var item in child.GetChildren())
                {
                    if (!TotpKeys.Contains(item.Key, StringComparer.OrdinalIgnoreCase))
                    {
                        problems.Add($"Windows:Totp:{item.Key} は未知の項目です。");
                    }
                    else if (!bool.TryParse(item.Value, out _))
                    {
                        problems.Add($"Windows:Totp:{item.Key} が true または false ではありません。");
                    }
                }
            }
            else if (child.Key.Equals("LoginIdAliases", StringComparison.OrdinalIgnoreCase))
            {
                if (child.Value is { Length: > 0 })
                {
                    problems.Add("Windows:LoginIdAliases はオブジェクトで指定してください。");
                }

                foreach (var item in child.GetChildren())
                {
                    // 値は配列だけ。単一の値は設定の結合が黙って捨てるため、起動を止める。
                    if (item.Value is { Length: > 0 } || !item.GetChildren().All(entry => int.TryParse(entry.Key, out var index) && index >= 0 && !entry.GetChildren().Any()))
                    {
                        problems.Add("Windows:LoginIdAliases の値は文字列の配列で指定してください。");
                    }
                }
            }
            else if (child.Key.Equals("CaseInsensitive", StringComparison.OrdinalIgnoreCase) && !bool.TryParse(child.Value, out _))
            {
                problems.Add("Windows:CaseInsensitive が true または false ではありません。");
            }
            else if (child.Key.Equals("Provider", StringComparison.OrdinalIgnoreCase) && !Enum.TryParse<WindowsLoginProvider>(child.Value, true, out _))
            {
                problems.Add("Windows:Provider が Auto、Iis、Negotiate のいずれでもありません。");
            }
            else if (child.Key.Equals("LoginIdFormat", StringComparison.OrdinalIgnoreCase) && !Enum.TryParse<WindowsLoginIdFormat>(child.Value, true, out _))
            {
                problems.Add("Windows:LoginIdFormat が Exact または AccountName ではありません。");
            }
            else if (child.Key.Equals("AllowedDomains", StringComparison.OrdinalIgnoreCase) && child.Value is { Length: > 0 })
            {
                problems.Add("Windows:AllowedDomains は配列で指定してください。");
            }
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("Windows の設定が不正です（黙って無視すると意図と違う動作になるため起動しません）: " + string.Join(" ", problems));
        }
    }
}
