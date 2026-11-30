using System.Text.Json;
using VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuer;

/// <summary>設定ファイルの問題（値は含めず、固定の英語の文言にする）。</summary>
public sealed class ConfigException(string message) : Exception(message);

/// <summary>
/// 設定ファイル（ラッパーの General.json と同じ形の JSON から、必要な項目だけを読む。ほかの項目は無視する）。
/// 資格情報は入れない。
/// </summary>
public sealed class IssuerConfig
{
    public int? TenantId { get; set; }
    public string DatabaseTimeZoneId { get; set; } = "UTC";
    public AccessRulesOptions AccessRules { get; set; } = new();

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    public static IssuerConfig Load(string path)
    {
        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new ConfigException("The config file cannot be read.");
        }

        return Parse(text);
    }

    public static IssuerConfig Parse(string text)
    {
        IssuerConfig? config;
        try
        {
            config = JsonSerializer.Deserialize<IssuerConfig>(text, Options);
        }
        catch (JsonException)
        {
            throw new ConfigException("The config file is not valid JSON or has a value of the wrong type.");
        }

        config ??= new IssuerConfig();
        config.AccessRules ??= new AccessRulesOptions();
        config.AccessRules.Allow ??= new AccessRuleSet();
        config.AccessRules.Deny ??= new AccessRuleSet();
        var problems = config.AccessRules.Validate();
        if (problems.Count > 0)
        {
            throw new ConfigException("AccessRules is invalid: " + string.Join(" ", problems));
        }

        try
        {
            TimeZoneInfo.FindSystemTimeZoneById(config.DatabaseTimeZoneId);
        }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException or ArgumentException)
        {
            throw new ConfigException("DatabaseTimeZoneId is not a known time zone.");
        }

        return config;
    }
}
