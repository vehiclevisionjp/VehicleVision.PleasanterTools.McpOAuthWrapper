using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// API キーモードの 2 段階目（Pleasanter に登録済みの TOTP。#298）の設定。既定は無効。
/// ラッパーは秘密を登録・再発行・保存せず、Users の SecretKey と EnableSecretKey を読んで 6 桁のコードを照合するだけ。
/// </summary>
public sealed class TotpOptions
{
    // true のときだけ、API キーの確認のあとに 6 桁のコードの入力画面を出す。
    public bool Enabled { get; set; }
    // true にすると、2 段階目を通らない経路（API キー以外のログインモード）が残る構成を起動時に拒否する。
    public bool Required { get; set; }
    // 現在の時間窓の前後、何窓ぶんまで許すか（既定 1 = 前後 30 秒）。0～2。
    public int DriftSteps { get; set; } = 1;
    // 15 分あたりの失敗の上限。利用者ごと、クライアント IP ごと。
    public int MaxAttemptsPerUser { get; set; } = 5;
    public int MaxAttemptsPerIp { get; set; } = 20;

    public void Validate()
    {
        if (DriftSteps is < 0 or > 2)
        {
            throw new InvalidOperationException("Totp:DriftSteps は 0～2 で設定してください。");
        }

        if (MaxAttemptsPerUser is < 1 or > 100 || MaxAttemptsPerIp is < 1 or > 1000)
        {
            throw new InvalidOperationException("Totp:MaxAttemptsPerUser は 1～100、Totp:MaxAttemptsPerIp は 1～1000 で設定してください。");
        }

        if (Required && !Enabled)
        {
            throw new InvalidOperationException("Totp:Required を true にするときは Totp:Enabled も true にしてください。");
        }
    }
}

/// <summary>TOTP の設定の生の値の検査。綴りの違う項目や型の合わない値が既定値（無効・緩い側）へ倒れる事故を防ぐ。値はメッセージに含めない。</summary>
public static class TotpConfigCheck
{
    private static readonly string[] Keys = ["Enabled", "Required", "DriftSteps", "MaxAttemptsPerUser", "MaxAttemptsPerIp"];
    private static readonly string[] PasswordKeys = ["Enabled", "AllowUnregistered"];

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        foreach (var child in general.GetSection("Totp").GetChildren())
        {
            var key = Keys.FirstOrDefault(x => x.Equals(child.Key, StringComparison.OrdinalIgnoreCase));
            if (key is null)
            {
                problems.Add($"Totp:{child.Key} は未知の項目です。");
            }
            else if (key is "Enabled" or "Required" && !bool.TryParse(child.Value, out _))
            {
                problems.Add($"Totp:{key} が true または false ではありません。");
            }
            else if (key is "DriftSteps" or "MaxAttemptsPerUser" or "MaxAttemptsPerIp" && !int.TryParse(child.Value, out _))
            {
                problems.Add($"Totp:{key} が整数ではありません。");
            }
        }

        // ID／パスワードモードの 2 段階目（#239）。綴りの違う項目が既定値（無効・拒否）へ倒れて意図とずれる事故を防ぐ。
        foreach (var child in general.GetSection("PasswordLogin:Totp").GetChildren())
        {
            var key = PasswordKeys.FirstOrDefault(x => x.Equals(child.Key, StringComparison.OrdinalIgnoreCase));
            if (key is null)
            {
                problems.Add($"PasswordLogin:Totp:{child.Key} は未知の項目です。");
            }
            else if (!bool.TryParse(child.Value, out _))
            {
                problems.Add($"PasswordLogin:Totp:{key} が true または false ではありません。");
            }
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("Totp の設定が不正です（黙って無視すると意図と違う動作になるため起動しません）: " + string.Join(" ", problems));
        }
    }
}
