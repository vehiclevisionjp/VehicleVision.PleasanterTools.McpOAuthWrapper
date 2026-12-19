using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 設定をラッパーの設定（<see cref="BridgeOptions"/>）へ結合する。型の合わない値があると、構成バインダーは例外を出し、
/// 内側の例外のメッセージに設定値が入る（例: <c>String 'xxx' was not recognized as a valid Boolean.</c>）。
/// 値が秘密（パスワード・クライアントシークレットなど）の項目で型を間違えると、起動失敗のログに値が出るため、
/// 項目名だけを示す例外へ置き換える（#382）。
/// </summary>
internal static partial class BridgeOptionsLoader
{
    public static BridgeOptions Load(IConfiguration general)
    {
        try
        {
            return general.Get<BridgeOptions>() ?? new();
        }
        catch (InvalidOperationException ex)
        {
            // 外側のメッセージ（Failed to convert configuration value at 'X' to type 'T'.）は項目名と型だけ。値を含む内側の例外は引き継がない。
            var path = PathPattern().Match(ex.Message) is { Success: true } match ? match.Groups[1].Value : "（項目を特定できません）";
            throw new InvalidOperationException(
                $"設定 {path} の値の型が合いません。値はログに出しません。型（真偽値・整数・文字列など）を確かめてください。");
        }
    }

    // 外側のメッセージは「Failed to convert configuration value '<値>' at '<項目>' to type '<型>'.」。値が文字列の途中に同じ形を含んでも、
    // 項目名には後ろの一致を使う（右から探す）。項目名の文字種も、設定のキーとして使える範囲に絞る。
    [GeneratedRegex(@"at '([A-Za-z0-9_:\-\[\]]{1,200})' to type '", RegexOptions.RightToLeft)]
    private static partial Regex PathPattern();
}
