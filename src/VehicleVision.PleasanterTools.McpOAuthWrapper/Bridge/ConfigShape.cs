using System.Globalization;
using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>設定の項目の型。Section は、中身を別の検査が見る節（ここでは、オブジェクトであることだけを確かめる）。</summary>
internal enum ConfigKind
{
    Text,
    Bool,
    Int,
    List,
    IntList,
    Section
}

/// <summary>
/// 設定の生の値の検査の共通部分。許可する項目の一覧（大文字小文字は区別しない）と型に照らして、未知の項目と型の誤りを集める。
/// null・空の値は、設定の結合が既定値のままにするため、未指定として許す。値そのものはメッセージに含めない。
/// </summary>
internal static class ConfigShape
{
    internal static Dictionary<string, ConfigKind> Keys(params (string Name, ConfigKind Kind)[] items)
        => items.ToDictionary(item => item.Name, item => item.Kind, StringComparer.OrdinalIgnoreCase);

    internal static void Check(IConfigurationSection section, IReadOnlyDictionary<string, ConfigKind> keys, List<string> problems)
        => Check(section.GetChildren(), keys, problems);

    internal static void Check(IEnumerable<IConfigurationSection> children, IReadOnlyDictionary<string, ConfigKind> keys, List<string> problems)
    {
        foreach (var child in children)
        {
            if (!keys.TryGetValue(child.Key, out var kind))
            {
                problems.Add($"{child.Path} は未知の項目です。");
                continue;
            }

            CheckValue(child, kind, problems);
        }
    }

    private static void CheckValue(IConfigurationSection item, ConfigKind kind, List<string> problems)
    {
        var hasChildren = item.GetChildren().Any();
        switch (kind)
        {
            case ConfigKind.Section:
                if (item.Value is { Length: > 0 })
                {
                    problems.Add($"{item.Path} は設定オブジェクトで指定してください。");
                }

                break;
            case ConfigKind.List:
            case ConfigKind.IntList:
                CheckList(item, kind, problems);
                break;
            case var _ when hasChildren:
                problems.Add($"{item.Path} は単一の値で指定してください。");
                break;
            case ConfigKind.Bool when !string.IsNullOrEmpty(item.Value) && !bool.TryParse(item.Value, out _):
                problems.Add($"{item.Path} が true または false ではありません。");
                break;
            case ConfigKind.Int when !IsUnsetOrInt(item.Value):
                problems.Add($"{item.Path} が整数ではありません。");
                break;
        }
    }

    private static void CheckList(IConfigurationSection list, ConfigKind kind, List<string> problems)
    {
        if (list.Value is { Length: > 0 })
        {
            problems.Add($"{list.Path} は配列で指定してください（環境変数では {list.Key}__0 の形式）。");
            return;
        }

        foreach (var entry in list.GetChildren())
        {
            if (!int.TryParse(entry.Key, out var index) || index < 0)
            {
                problems.Add($"{list.Path} は配列で指定してください（環境変数では {list.Key}__0 の形式）。");
                return;
            }

            if (entry.GetChildren().Any())
            {
                problems.Add($"{list.Path} の {index} 番目は単一の値で指定してください。");
            }
            else if (kind == ConfigKind.IntList && !IsUnsetOrInt(entry.Value))
            {
                problems.Add($"{list.Path} の {index} 番目が整数ではありません。");
            }
        }
    }

    private static bool IsUnsetOrInt(string? value)
        => string.IsNullOrEmpty(value) || int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out _);

    internal static void Throw(string section, List<string> problems)
    {
        if (problems.Count > 0)
        {
            throw new InvalidOperationException($"{section} の設定が不正です（黙って無視すると意図と違う動作になるため起動しません）: " + string.Join(" ", problems));
        }
    }
}
