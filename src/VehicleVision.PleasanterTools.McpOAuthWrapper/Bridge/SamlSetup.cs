using Microsoft.Extensions.DependencyInjection.Extensions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// SAML 連携ログインモード（#255）の組み込み。IdP の鍵・メタデータの保持だけを登録する。
// 要求の組み立てと応答の検証は SamlProtocol（ITfoxtec.Identity.Saml2）と SamlRules、画面側は AuthorizationController.Saml.cs。
public static class SamlSetup
{
    public static void AddSamlLogin(this WebApplicationBuilder builder)
    {
        // OIDC と同じ、Users に対応付けた結果の票（数値の ID と使い捨ての値だけ）を引き渡しに使う。
        builder.Services.TryAddSingleton<IdpTicketProtector>();
        builder.Services.AddSingleton(provider => new SamlIdpKeys(provider.GetRequiredService<BridgeOptions>(),
            provider.GetRequiredService<ILogger<SamlIdpKeys>>(), provider.GetService<TimeProvider>()));
    }
}
