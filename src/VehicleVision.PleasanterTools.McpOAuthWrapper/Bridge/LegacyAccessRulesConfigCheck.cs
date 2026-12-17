using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 旧名の設定 AccessRules（現在は ConnectionAccess。#317）の検出。設定の結合は未知の項目を黙って捨てるため、
/// 残っていると、拒否の規則が効かないまま起動してしまう。JSON でも環境変数でも、大文字小文字を問わず、
/// 書かれていれば起動時に拒否する。値そのものはメッセージに含めない。
/// Admin と ToolSets の中の AccessRules は別の設定で、名前は変わらない。
/// </summary>
public static class LegacyAccessRulesConfigCheck
{
    public static void Validate(IConfiguration general)
    {
        if (!general.GetChildren().Any(child => child.Key.Equals("AccessRules", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        throw new InvalidOperationException(
            "設定の AccessRules は ConnectionAccess へ改名しました（#317）。旧名は読まないため、そのままでは拒否の規則が効きません。"
            + "General.json の AccessRules を ConnectionAccess へ書き換えてください"
            + "（環境変数なら MCP_GENERAL_AccessRules__… を MCP_GENERAL_ConnectionAccess__… へ）。"
            + "中の Allow・Deny と項目の名前・意味は変わりません。Admin と ToolSets の中の AccessRules は、名前を変えません。");
    }
}
