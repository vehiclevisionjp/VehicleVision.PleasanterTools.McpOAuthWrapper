using System.Reflection;
using Microsoft.Extensions.Configuration;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// 起動時の設定の検査（綴り・型。#352）。最上位・PasswordLogin・PasswordLogin:Ldap・PleasanterSession・Admin。
public class ConfigCheckTests
{
    private static IConfiguration Config(params (string Key, string? Value)[] items)
        => new ConfigurationBuilder().AddInMemoryCollection(items.ToDictionary(i => i.Key, i => i.Value)).Build();

    private static string Rejected(Action<IConfiguration> validate, params (string Key, string? Value)[] items)
        => Assert.Throws<InvalidOperationException>(() => validate(Config(items))).Message;

    private static readonly (string Name, Action<IConfiguration> Validate, string Prefix, (string Key, string Value)[] Good)[] Sections =
    [
        ("最上位", GeneralConfigCheck.Validate, "", [("Enabled", "true"), ("TenantId", "2"), ("LoginModes:0", "ApiKey"), ("Clients:0:ClientId", "c"), ("Clients:0:RedirectUris:0", "https://a.example/cb"), ("Clients:0:ClientType", "confidential"),
            ("SigningCertificateCloud:Provider", "AzureKeyVault"), ("TrustedProxyNetworks:0", "10.0.0.0/8"), ("ForwardLimit", "1"), ("SharedApiKeyUserId", "")]),
        ("PasswordLogin", PasswordLoginConfigCheck.Validate, "PasswordLogin:", [("Provider", "LDAP"), ("MaxAttemptsPerIp", "20"), ("Ldap:LdapSearchRoot", "ldaps://h/dc=x"), ("Ldap:TimeoutSeconds", "10"), ("Totp:Enabled", "true")]),
        ("PleasanterSession", PleasanterSessionConfigCheck.Validate, "PleasanterSession:", [("CookieName", ".c"), ("AllowInternalHttp", "true"), ("TimeoutSeconds", "10"), ("AllowCreateApiKey", "false")]),
        ("Admin", AdminConfigCheck.Validate, "Admin:", [("Enabled", "true"), ("AllowedUserIds:0", "5"), ("IncludeTenantManagers", "true"), ("AccessRules:Allow:UserIds:0", "5")])
    ];

    [Fact]
    public void 正しい設定は通り大文字小文字の違いも通る()
    {
        foreach (var (_, validate, prefix, good) in Sections)
        {
            validate(Config(good.Select(i => (Key: prefix + i.Key, (string?)i.Value)).ToArray()));
            validate(Config(good.Select(i => (Key: (prefix + i.Key).ToUpperInvariant(), (string?)i.Value)).ToArray()));
            validate(Config(good.Select(i => (Key: (prefix + i.Key).ToLowerInvariant(), (string?)i.Value)).ToArray()));
        }
    }

    [Fact]
    public void 未知の項目は綴りの誤りとして拒否し値は出さない()
    {
        var top = Rejected(GeneralConfigCheck.Validate, ("TenantID", "1"), ("Enabeld", "secret-looking"));
        Assert.Contains("Enabeld は未知の項目", top);
        Assert.DoesNotContain("secret-looking", top);
        Assert.Contains("SigningCertificateCloud:Provder は未知の項目", Rejected(GeneralConfigCheck.Validate, ("SigningCertificateCloud:Provder", "x")));
        Assert.Contains("Clients:0:ClientIds は未知の項目", Rejected(GeneralConfigCheck.Validate, ("Clients:0:ClientIds", "x")));
        Assert.Contains("PasswordLogin:MaxAttemptPerIp は未知の項目", Rejected(PasswordLoginConfigCheck.Validate, ("PasswordLogin:MaxAttemptPerIp", "5")));
        Assert.Contains("PasswordLogin:Ldap:LdapSearchRot は未知の項目", Rejected(PasswordLoginConfigCheck.Validate, ("PasswordLogin:Ldap:LdapSearchRot", "x")));
        Assert.Contains("PleasanterSession:Timeout は未知の項目", Rejected(PleasanterSessionConfigCheck.Validate, ("PleasanterSession:Timeout", "5")));
        Assert.Contains("Admin:AllowedUserId は未知の項目", Rejected(AdminConfigCheck.Validate, ("Admin:AllowedUserId:0", "5")));
    }

    [Fact]
    public void 型の誤りは拒否し値は出さない()
    {
        foreach (var (key, value) in new[] { ("Enabled", "yes"), ("EnableSse", "1"), ("TenantId", "one"), ("MaxDynamicClients", "1.5"), ("AccessTokenMinutes", "15m"), ("RefreshTokenDays", "1.5"), ("Clients", "x"),
            ("Clients:0:RedirectUris", "https://a.example/cb"), ("LoginModes", "ApiKey"), ("AllowedOrigins", "https://a.example"), ("TrustedProxyAddresses", "10.0.0.1"), ("Oidc", "x"), ("Admin", "x"), ("Issuer:a", "b") })
        {
            Assert.NotEmpty(Rejected(GeneralConfigCheck.Validate, (key, value)));
        }

        foreach (var (key, value) in new[] { ("PasswordLogin:MaxAttemptsPerIp", "x"), ("PasswordLogin:Provider:a", "b"), ("PasswordLogin:Ldap:TimeoutSeconds", "x"), ("PasswordLogin:Ldap", "x") })
        {
            Assert.NotEmpty(Rejected(PasswordLoginConfigCheck.Validate, (key, value)));
        }

        foreach (var (key, value) in new[] { ("PleasanterSession:AllowInternalHttp", "yes"), ("PleasanterSession:AllowCreateApiKey", "x"), ("PleasanterSession:TimeoutSeconds", "x") })
        {
            Assert.NotEmpty(Rejected(PleasanterSessionConfigCheck.Validate, (key, value)));
        }

        foreach (var (key, value) in new[] { ("Admin:Enabled", "x"), ("Admin:AllowedUserIds", "5"), ("Admin:AllowedUserIds:0", "abc"), ("Admin:EnableConnectorExport", "x") })
        {
            Assert.NotEmpty(Rejected(AdminConfigCheck.Validate, (key, value)));
        }

        var message = Rejected(PasswordLoginConfigCheck.Validate, ("PasswordLogin:MaxAttemptsPerIp", "secret-looking"));
        Assert.Contains("PasswordLogin:MaxAttemptsPerIp が整数ではありません", message);
        Assert.DoesNotContain("secret-looking", message);
    }

    [Fact]
    public void 未指定のnullと空の値は既定値のままなので許す()
    {
        GeneralConfigCheck.Validate(Config(("Enabled", null), ("TenantId", ""), ("LoginModes", ""), ("SharedApiKeyUserId", null)));
        AdminConfigCheck.Validate(Config(("Admin:Enabled", ""), ("Admin:AllowedUserIds", null)));
        PasswordLoginConfigCheck.Validate(Config(("PasswordLogin:MaxAttemptsPerIp", "")));
    }

    [Fact]
    public void 旧名の項目は専用の案内が先に出る()
    {
        var config = Config(("AccessRules:Deny:UserIds:0", "5"));
        var legacy = Assert.Throws<InvalidOperationException>(() => LegacyAccessRulesConfigCheck.Validate(config));
        Assert.Contains("ConnectionAccess", legacy.Message);
        Assert.Throws<InvalidOperationException>(() => SharedApiKeyConfigCheck.Validate(Config(("SharedApiKeyUserId", "5"))));
        // 空の SharedApiKeyUserId は、これまでどおり持ち越しとして許す。
        GeneralConfigCheck.Validate(Config(("SharedApiKeyUserId", "")));
    }

    [Fact]
    public void 配布の設定例は全ての検査を通る()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "src", "VehicleVision.PleasanterTools.McpOAuthWrapper", "App_Data", "Parameters", "General.example.json")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        var general = new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(directory.FullName, "src", "VehicleVision.PleasanterTools.McpOAuthWrapper", "App_Data", "Parameters", "General.example.json")).Build();
        foreach (var validate in new Action<IConfiguration>[]
        {
            AccessRulesConfigCheck.Validate, LegacyAccessRulesConfigCheck.Validate, SharedApiKeyConfigCheck.Validate, OidcConfigCheck.Validate,
            IdentityProvidersConfigCheck.Validate, IdpAttributeAccessConfigCheck.ValidateScope, WindowsLoginConfigCheck.Validate, TotpConfigCheck.Validate,
            SamlConfigCheck.Validate, McpRateLimitConfigCheck.Validate, TrustedProxySettings.ValidateRaw, GeneralConfigCheck.Validate,
            PasswordLoginConfigCheck.Validate, PleasanterSessionConfigCheck.Validate, AdminConfigCheck.Validate
        })
        {
            validate(general);
        }
    }

    // 許可する項目の一覧と、対応する *Options の公開プロパティ（名前と型）が食い違ったら落ちる。項目を足したら、検査の一覧も足す。
    [Fact]
    public void 許可する項目の一覧はOptionsの公開プロパティと一致する()
    {
        AssertMatches(GeneralConfigCheck.TopKeys, typeof(BridgeOptions));
        AssertMatches(GeneralConfigCheck.CloudCertificateKeys, typeof(CloudCertificateOptions));
        AssertMatches(GeneralConfigCheck.ClientKeys, typeof(OAuthClient));
        AssertMatches(PasswordLoginConfigCheck.Keys, typeof(PasswordLoginOptions));
        AssertMatches(PasswordLoginConfigCheck.LdapKeys, typeof(PasswordLdapOptions));
        AssertMatches(PleasanterSessionConfigCheck.Keys, typeof(PleasanterSessionOptions));
        AssertMatches(AdminConfigCheck.Keys, typeof(BridgeAdminOptions));
    }

    private static void AssertMatches(IReadOnlyDictionary<string, ConfigKind> keys, Type options)
    {
        var properties = options.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.SetMethod is { IsPublic: true }).ToDictionary(p => p.Name, p => p.PropertyType);
        Assert.Equal(properties.Keys.OrderBy(x => x, StringComparer.Ordinal), keys.Keys.OrderBy(x => x, StringComparer.Ordinal));
        foreach (var (name, type) in properties)
        {
            Assert.True(keys[name] == KindOf(type), $"{options.Name}.{name} の型の種類が一覧と食い違います。");
        }
    }

    private static ConfigKind KindOf(Type type)
    {
        if (type == typeof(bool))
        {
            return ConfigKind.Bool;
        }

        if (type == typeof(int))
        {
            return ConfigKind.Int;
        }

        if (type == typeof(string))
        {
            return ConfigKind.Text;
        }

        if (type == typeof(List<string>))
        {
            return ConfigKind.List;
        }

        return type == typeof(List<int>) ? ConfigKind.IntList : ConfigKind.Section;
    }
}
