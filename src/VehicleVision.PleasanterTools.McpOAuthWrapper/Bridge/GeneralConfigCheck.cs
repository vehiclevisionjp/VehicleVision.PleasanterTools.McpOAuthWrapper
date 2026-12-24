using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 最上位の項目（General.json と環境変数 MCP_GENERAL_ だけを集めた、ラッパー専用の設定の直下）の生の値の検査。
/// 設定の結合は、綴りの違う項目や型の合わない値を黙って捨てるため、既定値のまま動き続ける事故を防ぐ目的で、起動時に厳密に確かめる。
/// ASP.NET Core の設定（appsettings.json・ホスティング・ログ・Kestrel）は、別の設定の入れ物から読むため、ここには混ざらない。
/// 値そのものはメッセージに含めない。
/// </summary>
public static class GeneralConfigCheck
{
    // 廃止した項目（SharedApiKeyUserId）は、空の値だけを許す持ち越しとして SharedApiKeyConfigCheck が先に検査する（値があれば拒否済み）。
    private const string RetiredKey = "SharedApiKeyUserId";

    internal static readonly IReadOnlyDictionary<string, ConfigKind> TopKeys = ConfigShape.Keys(
        ("Enabled", ConfigKind.Bool), ("Issuer", ConfigKind.Text), ("PleasanterUrl", ConfigKind.Text), ("TenantId", ConfigKind.Int),
        ("DatabaseTimeZoneId", ConfigKind.Text), ("StateStore", ConfigKind.Text), ("KvsConnectionString", ConfigKind.Text),
        ("KvsKeyPrefix", ConfigKind.Text), ("StateDirectory", ConfigKind.Text),
        ("SigningCertificatePath", ConfigKind.Text), ("EncryptionCertificatePath", ConfigKind.Text),
        ("SigningCertificateBase64", ConfigKind.Text), ("EncryptionCertificateBase64", ConfigKind.Text),
        ("SigningCertificateThumbprint", ConfigKind.Text), ("EncryptionCertificateThumbprint", ConfigKind.Text),
        ("CertificateStoreName", ConfigKind.Text), ("CertificateStoreLocation", ConfigKind.Text),
        ("SigningCertificateCloud", ConfigKind.Section), ("EncryptionCertificateCloud", ConfigKind.Section),
        ("PreviousSigningCertificatePath", ConfigKind.Text), ("PreviousEncryptionCertificatePath", ConfigKind.Text),
        ("PreviousSigningCertificateBase64", ConfigKind.Text), ("PreviousEncryptionCertificateBase64", ConfigKind.Text),
        ("PreviousSigningCertificateThumbprint", ConfigKind.Text), ("PreviousEncryptionCertificateThumbprint", ConfigKind.Text),
        ("PreviousSigningCertificateCloud", ConfigKind.Section), ("PreviousEncryptionCertificateCloud", ConfigKind.Section),
        ("CertificatePassword", ConfigKind.Text), ("AllowDevelopmentHttp", ConfigKind.Bool),
        ("RequireTls", ConfigKind.Bool),
        ("TrustedProxyAddresses", ConfigKind.List), ("TrustedProxyNetworks", ConfigKind.List), ("ForwardLimit", ConfigKind.Int),
        ("AllowedOrigins", ConfigKind.List), ("EnableCors", ConfigKind.Bool), ("Clients", ConfigKind.Section), ("AllowedRedirectUris", ConfigKind.List),
        ("AllowDynamicClientRegistration", ConfigKind.Bool), ("MaxDynamicClients", ConfigKind.Int),
        ("AccessTokenMinutes", ConfigKind.Int), ("RefreshTokenDays", ConfigKind.Int),
        ("AccessTokenFormat", ConfigKind.Text), ("DirectApiKey", ConfigKind.Section),
        ("LoginModes", ConfigKind.List), ("PleasanterSession", ConfigKind.Section), ("PasswordLogin", ConfigKind.Section),
        ("PasskeyLogin", ConfigKind.Section),
        ("ConnectionAccess", ConfigKind.Section), ("Oidc", ConfigKind.Section), ("Windows", ConfigKind.Section),
        ("Totp", ConfigKind.Section), ("Saml", ConfigKind.Section), ("IdentityProviders", ConfigKind.Section),
        ("McpRateLimit", ConfigKind.Section), ("Admin", ConfigKind.Section), ("AutoIssueApiKey", ConfigKind.Section), ("ToolSets", ConfigKind.Section),
        ("BearerToken", ConfigKind.Section),
        ("AllowIssuerSubPath", ConfigKind.Bool), ("McpPath", ConfigKind.Text), ("EnableSse", ConfigKind.Bool),
        ("AuditToolCalls", ConfigKind.Bool),
        ("ForwardClientIpToMcp", ConfigKind.Bool),
        ("IpRestrictionExcludeMembers", ConfigKind.List));

    internal static readonly IReadOnlyDictionary<string, ConfigKind> CloudCertificateKeys = ConfigShape.Keys(
        ("Provider", ConfigKind.Text), ("SecretId", ConfigKind.Text), ("Version", ConfigKind.Text), ("Region", ConfigKind.Text),
        ("OciAuthentication", ConfigKind.Text), ("OciConfigProfile", ConfigKind.Text));

    internal static readonly IReadOnlyDictionary<string, ConfigKind> DirectApiKeyKeys = ConfigShape.Keys(
        ("Enabled", ConfigKind.Bool), ("MaxFailedAttemptsPerIp", ConfigKind.Int));

    internal static readonly IReadOnlyDictionary<string, ConfigKind> ClientKeys = ConfigShape.Keys(
        ("ClientId", ConfigKind.Text), ("DisplayName", ConfigKind.Text), ("RedirectUris", ConfigKind.List),
        ("ClientType", ConfigKind.Text), ("ClientSecret", ConfigKind.Text));

    /// <summary>
    /// クライアントシークレットが General.json に書かれていないかを、ファイルだけの設定で確かめる。値はメッセージに含めない。
    /// </summary>
    public static void ValidateSecretsNotInFile(IConfiguration fileOnly)
    {
        var problems = new List<string>();
        foreach (var client in fileOnly.GetSection("Clients").GetChildren())
        {
            if (!string.IsNullOrEmpty(client["ClientSecret"]))
            {
                problems.Add($"Clients:{client.Key}:ClientSecret は General.json に書かず、環境変数 MCP_GENERAL_Clients__{client.Key}__ClientSecret で指定してください。");
            }
        }

        ConfigShape.Throw("最上位", problems);
    }

    public static void Validate(IConfiguration general)
    {
        var problems = new List<string>();
        ConfigShape.Check(general.GetChildren().Where(child => !child.Key.Equals(RetiredKey, StringComparison.OrdinalIgnoreCase)), TopKeys, problems);
        foreach (var name in new[] { "SigningCertificateCloud", "EncryptionCertificateCloud", "PreviousSigningCertificateCloud", "PreviousEncryptionCertificateCloud" })
        {
            ConfigShape.Check(general.GetSection(name), CloudCertificateKeys, problems);
        }

        ConfigShape.Check(general.GetSection("DirectApiKey"), DirectApiKeyKeys, problems);

        var clients = general.GetSection("Clients");
        if (clients.Value is { Length: > 0 })
        {
            problems.Add("Clients は配列（要素ごとに ClientId・DisplayName・RedirectUris）で指定してください。");
        }

        foreach (var client in clients.GetChildren())
        {
            if (!int.TryParse(client.Key, out _) || client.Value is { Length: > 0 })
            {
                problems.Add($"{client.Path} は配列の要素（オブジェクト）で指定してください。");
                continue;
            }

            ConfigShape.Check(client, ClientKeys, problems);
        }

        ConfigShape.Throw("最上位", problems);
    }
}