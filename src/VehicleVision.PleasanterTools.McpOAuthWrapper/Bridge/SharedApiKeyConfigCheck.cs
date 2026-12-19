using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 廃止した設定 SharedApiKeyUserId（共通アカウント。#301）の検出。設定の結合は未知の項目を黙って捨てるため、
/// 残っていると「共通アカウントで接続できる」と誤解したまま動いてしまう。値があれば起動時に拒否する。
/// null・空の値は、古い設定例からの持ち越しで何も指定していないのと同じなので許す。値そのものはメッセージに含めない。
/// </summary>
public static class SharedApiKeyConfigCheck
{
    public static void Validate(IConfiguration general)
    {
        var item = general.GetChildren().FirstOrDefault(child => child.Key.Equals("SharedApiKeyUserId", StringComparison.OrdinalIgnoreCase));
        if (item is null || (string.IsNullOrWhiteSpace(item.Value) && !item.GetChildren().Any()))
        {
            return;
        }

        throw new InvalidOperationException(
            "SharedApiKeyUserId（共通アカウント）は廃止しました。設定から削除してください。"
            + "共通の権限で使わせたい場合は、Pleasanter に共通のアカウントを作って権限を与え、そのアカウントの API キーで接続してください。"
            + "流量制限の枠と監査の主体がそのアカウント 1 つになるため、同じキーの値を複数の利用者に持たせないでください。");
    }
}
