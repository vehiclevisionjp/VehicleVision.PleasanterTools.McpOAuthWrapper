using System.Globalization;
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
        BridgeOptions options;
        try
        {
            options = general.Get<BridgeOptions>() ?? new();
        }
        catch (InvalidOperationException ex)
        {
            // 外側のメッセージ（Failed to convert configuration value at 'X' to type 'T'.）は項目名と型だけ。値を含む内側の例外は引き継がない。
            var path = PathPattern().Match(ex.Message) is { Success: true } match ? match.Groups[1].Value : "（項目を特定できません）";
            throw new InvalidOperationException(
                $"設定 {path} の値の型が合いません。値はログに出しません。型（真偽値・整数・文字列など）を確かめてください。");
        }

        LoadUserMappings(general, options);
        return options;
    }

    // 対応表（UserMappings）は、構成の生の値から読み直す。識別子に ':'（構成の階層の区切り）を含むと、構成バインダーは黙って落とすため、
    // 下の階層を ':' でつないで元の識別子に戻す。大文字小文字だけが違う識別子は、構成の仕組み上、区別して登録できない。
    private static void LoadUserMappings(IConfiguration general, BridgeOptions options)
    {
        Fill(options.Oidc.UserMappings, general.GetSection("Oidc:UserMappings"), "Oidc:UserMappings");
        Fill(options.Saml.UserMappings, general.GetSection("Saml:UserMappings"), "Saml:UserMappings");
        // 要素は Id で対応付ける。バインダーが要素を落としても、別の IdP の対応表と取り違えない（Id の重複は起動時の検査が拒否する）。
        var elements = general.GetSection("IdentityProviders").GetChildren().ToList();
        foreach (var entry in options.IdentityProviders)
        {
            if (elements.FirstOrDefault(e => string.Equals(e["Id"], entry.Id, StringComparison.Ordinal)) is not { } element)
            {
                continue;
            }

            if (entry.Oidc is { } oidc)
            {
                Fill(oidc.UserMappings, element.GetSection("Oidc:UserMappings"), $"IdentityProviders[{entry.Id}]:Oidc:UserMappings");
            }

            if (entry.Saml is { } saml)
            {
                Fill(saml.UserMappings, element.GetSection("Saml:UserMappings"), $"IdentityProviders[{entry.Id}]:Saml:UserMappings");
            }
        }
    }

    private static void Fill(Dictionary<string, int> mappings, IConfigurationSection section, string label)
    {
        mappings.Clear();
        if (section.Value is { Length: > 0 })
        {
            throw Invalid(label);
        }

        Add(mappings, section, "", label);
    }

    private static void Add(Dictionary<string, int> mappings, IConfigurationSection section, string prefix, string label)
    {
        foreach (var child in section.GetChildren())
        {
            var key = prefix + child.Key;
            var nested = child.GetChildren().Any();
            if (child.Value is { Length: > 0 } || !nested)
            {
                if (!int.TryParse(child.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var userId) || userId <= 0)
                {
                    throw Invalid(label);
                }

                mappings[key] = userId;
            }

            if (nested)
            {
                Add(mappings, child, key + ":", label);
            }
        }
    }

    // 識別子と値はログに出さない。
    private static InvalidOperationException Invalid(string label)
        => new($"{label} は「IdP の識別子: 正の整数の UserId」の対応表（オブジェクト）で指定してください。");

    // 外側のメッセージは「Failed to convert configuration value '<値>' at '<項目>' to type '<型>'.」。値が文字列の途中に同じ形を含んでも、
    // 項目名には後ろの一致を使う（右から探す）。項目名の文字種も、設定のキーとして使える範囲に絞る。
    [GeneratedRegex(@"at '([A-Za-z0-9_:\-\[\]]{1,200})' to type '", RegexOptions.RightToLeft)]
    private static partial Regex PathPattern();
}
