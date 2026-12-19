using Microsoft.Extensions.DependencyInjection.Extensions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// IdP ごとの鍵・メタデータの保持（Id で引く）。IdP ごとに別の取得・更新の状態を持ち、別の IdP の鍵を使わせない。
public sealed class SamlIdpKeyRegistry : IDisposable
{
    private readonly Dictionary<string, SamlIdpKeys> keys;

    public SamlIdpKeyRegistry(BridgeOptions options, ILoggerFactory loggers, TimeProvider? time)
    {
        keys = options.IdpProviders().Where(p => p.IsSaml)
            .ToDictionary(p => p.Id, p => new SamlIdpKeys(p.Saml!, p.Id, loggers.CreateLogger<SamlIdpKeys>(), time), StringComparer.Ordinal);
    }

    public SamlIdpKeys? Get(string id) => keys.GetValueOrDefault(id);

    public void Dispose()
    {
        foreach (var item in keys.Values)
        {
            item.Dispose();
        }
    }
}

// SAML 連携ログインモード（#255）の組み込み。IdP の鍵・メタデータの保持だけを登録する。
// 要求の組み立てと応答の検証は SamlProtocol（ITfoxtec.Identity.Saml2）と SamlRules、画面側は AuthorizationController.Saml.cs。
public static class SamlSetup
{
    public static void AddSamlLogin(this WebApplicationBuilder builder)
    {
        // OIDC と同じ、Users に対応付けた結果の票（数値の ID と使い捨ての値だけ）を引き渡しに使う。
        builder.Services.TryAddSingleton<IdpTicketProtector>();
        builder.Services.AddSingleton(provider => new SamlIdpKeyRegistry(provider.GetRequiredService<BridgeOptions>(),
            provider.GetRequiredService<ILoggerFactory>(), provider.GetService<TimeProvider>()));
    }
}
