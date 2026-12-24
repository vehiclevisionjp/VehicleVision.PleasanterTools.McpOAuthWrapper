using System.Text.RegularExpressions;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

// 追加の IdP の 1 件分の設定（IdentityProviders の配列の要素。#297）。Protocol が Oidc なら Oidc、Saml なら Saml に、
// 単一の Oidc・Saml と同じ項目（DisplayName を除く。表示名は要素の DisplayName）を書く。
public sealed class IdentityProviderOptions
{
    // URL・Cookie 名・監査ログに入る識別子。英小文字・数字・ハイフン（先頭と末尾は英小文字か数字）、1～32 文字、重複不可。
    public string Id { get; set; } = "";
    // 認可画面のボタンに出す名前（必須）。
    public string DisplayName { get; set; } = "";
    // Oidc または Saml。
    public string Protocol { get; set; } = "";
    public OidcLoginOptions? Oidc { get; set; }
    public SamlLoginOptions? Saml { get; set; }
}

/// <summary>
/// 実行時に有効な IdP の 1 件（旧来の単一の Oidc・Saml、または IdentityProviders の要素）。URL・Cookie・状態の名前をここから決める。
/// 旧来の設定（IsLegacy）は、これまでの URL（/account/oidc/callback、/account/saml/acs など）と Cookie 名を変えない。
/// </summary>
public sealed partial record IdpProvider(string Id, string Protocol, string DisplayName, bool IsLegacy, OidcLoginOptions? Oidc, SamlLoginOptions? Saml)
{
    public const string LegacyOidcId = "oidc";
    public const string LegacySamlId = "saml";

    // 追加の IdP の Id に使えない名前。旧来の URL の部品（callback・acs など）と旧来の Id（oidc・saml）。
    internal static readonly string[] ReservedIds = ["callback", "complete", "acs", "metadata", "slo", "signed-out", "remote-signout", LegacyOidcId, LegacySamlId];

    [GeneratedRegex(@"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$", RegexOptions.CultureInvariant)]
    internal static partial Regex IdPattern();

    public bool IsOidc => Oidc is not null;
    public bool IsSaml => Saml is not null;
    public IdpMatchOptions Match => Oidc?.Match ?? Saml!.Match;
    public IReadOnlyDictionary<string, int> UserMappings => Oidc?.UserMappings ?? Saml!.UserMappings;

    // 認可画面・認証ハンドラーが使う、プロバイダーごとの名前。
    public string Scheme => IsLegacy ? OidcLoginOptions.Scheme : OidcLoginOptions.Scheme + ":" + Id;
    public string OidcCallbackPath => IsLegacy ? OidcLoginOptions.CallbackPath : $"/account/oidc/{Id}/callback";
    public string OidcSignedOutPath => IsLegacy ? "/account/oidc/signed-out" : $"/account/oidc/{Id}/signed-out";
    public string OidcRemoteSignOutPath => IsLegacy ? "/account/oidc/remote-signout" : $"/account/oidc/{Id}/remote-signout";
    public string OidcCookieSuffix => IsLegacy ? "" : "." + Id;
    public string SamlCookieSuffix => IsLegacy ? "" : "." + Id;
    public string StartPath => IsOidc ? (IsLegacy ? "/account/oidc" : $"/account/oidc/{Id}") : (IsLegacy ? SamlLoginOptions.StartPath : $"/account/saml/{Id}");
    public string SamlAcsPath => IsLegacy ? SamlLoginOptions.AcsPath : $"/account/saml/{Id}/acs";
    public string SamlSloPath => IsLegacy ? SamlLoginOptions.SloPath : $"/account/saml/{Id}/slo";
    // IdP に登録する SLO の URL。
    public string SamlSloUrl(BridgeOptions options) => new Uri(new Uri(options.Issuer), SamlSloPath.TrimStart('/')).AbsoluteUri;
    public string SamlMetadataPath => IsLegacy ? SamlLoginOptions.MetadataPath : $"/account/saml/{Id}/metadata";

    // IdP に登録するリダイレクト URI（サブパスでも PathBase を含む）。
    public string OidcCallbackUri(BridgeOptions options) => new Uri(new Uri(options.Issuer), OidcCallbackPath.TrimStart('/')).AbsoluteUri;
    // IdP に登録する ACS の URL。
    public string SamlAcsUrl(BridgeOptions options) => new Uri(new Uri(options.Issuer), SamlAcsPath.TrimStart('/')).AbsoluteUri;
    // この製品（SP）の EntityID。設定が空なら、SP のメタデータの URL。
    public string SamlSpEntityId(BridgeOptions options)
        => Saml!.EntityId.Length > 0 ? Saml.EntityId : new Uri(new Uri(options.Issuer), SamlMetadataPath.TrimStart('/')).AbsoluteUri;

    // 同意の票の使い捨ての印。プロバイダーごとに分け、別の IdP の流れの票を同じ印として消費させない。
    internal static string TicketMark(string provider, string nonce) => OidcSetup.TicketIdPrefix + provider + ":" + nonce;
}

public static class IdpProviderRules
{
    // IdP（発行者・EntityID）の二重登録と、同じ列の照合の衝突を、起動時に拒否する（#297）。
    internal static void CheckConflicts(IReadOnlyList<IdpProvider> providers)
    {
        foreach (var group in providers.Where(p => p.IsOidc).GroupBy(p => p.Oidc!.NormalizedAuthority, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
        {
            throw new InvalidOperationException($"同じ IdP（OIDC の Authority）を二重に登録できません（ID: {string.Join("、", group.Select(p => p.Id))}）。");
        }

        foreach (var group in providers.Where(p => p.IsSaml).GroupBy(p => p.Saml!.IdpEntityId, StringComparer.Ordinal).Where(g => g.Count() > 1))
        {
            throw new InvalidOperationException($"同じ IdP（SAML の IdpEntityId）を二重に登録できません（ID: {string.Join("、", group.Select(p => p.Id))}）。");
        }

        foreach (var group in providers.Where(p => p.IsSaml && p.Saml!.EntityId.Length > 0).GroupBy(p => p.Saml!.EntityId, StringComparer.Ordinal).Where(g => g.Count() > 1))
        {
            throw new InvalidOperationException($"SAML の EntityId（この製品側）が重複しています（ID: {string.Join("、", group.Select(p => p.Id))}）。IdP ごとに別の値にしてください。");
        }

        CheckMatchCollisions(providers);
    }

    // 複数の IdP が同じ Users の列で照合すると、別の IdP の同じ値の人と取り違える。安全側の既定は、起動を拒否すること。
    // 同じ列を使う IdP が 2 つ以上あるときは、(a) すべてが重ならない ValuePrefix を持つ、または (b) すべてが AllowSharedColumn を明示する、のどちらかだけを許す。
    private static void CheckMatchCollisions(IReadOnlyList<IdpProvider> providers)
    {
        // 対応表（UserMappings）の IdP は、値が自分の表の中だけで解釈されるため、列の照合の衝突の対象にしない（#430）。
        // 旧来の Oidc・Saml だけの組み合わせは、従来どおり検査しない（後方互換。両方とも IdP 自体が管理者の登録した 1 つずつ）。追加の IdP を含む組から検査する。
        foreach (var group in providers.Where(p => p.UserMappings.Count == 0).GroupBy(p => p.Match.Column, StringComparer.Ordinal).Where(g => g.Count() > 1 && g.Any(p => !p.IsLegacy)))
        {
            var ids = string.Join("、", group.Select(p => p.Id));
            var shared = group.Count(p => p.Match.AllowSharedColumn);
            if (shared == group.Count())
            {
                continue;
            }

            if (shared > 0)
            {
                throw new InvalidOperationException($"{group.Key} 列を使う IdP（ID: {ids}）に、AllowSharedColumn を明示したものと、していないものが混在しています。"
                    + "すべてに明示するか、すべてに ValuePrefix を指定してください。");
            }

            var prefixes = group.Select(p => (p.Id, Prefix: p.Match.ValuePrefix)).ToList();
            if (prefixes.Any(x => x.Prefix.Length == 0))
            {
                throw new InvalidOperationException($"{group.Key} 列を複数の IdP（ID: {ids}）が使っています。別の IdP の同じ値の人と取り違えないよう、"
                    + "Match:ValuePrefix（IdP ごとに異なる接頭辞）を指定してください（同じ値の空間を共有してよいと確かめた場合だけ、すべての IdP に Match:AllowSharedColumn を true にします）。");
            }

            foreach (var a in prefixes)
            {
                foreach (var b in prefixes.Where(b => b.Id != a.Id))
                {
                    if (a.Prefix.StartsWith(b.Prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"{group.Key} 列の Match:ValuePrefix が重なっています（ID: {a.Id} と {b.Id}）。"
                            + "どの接頭辞も、ほかの接頭辞の先頭と一致しない（大文字小文字も区別しない）ようにしてください。");
                    }
                }
            }
        }
    }

    internal static void Validate(BridgeOptions options, bool allowHttp)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (entry, index) in options.IdentityProviders.Select((e, i) => (e, i)))
        {
            var label = $"IdentityProviders[{index}]";
            if (!IdpProvider.IdPattern().IsMatch(entry.Id))
            {
                throw new InvalidOperationException($"{label}:Id は英小文字・数字・ハイフン（先頭と末尾は英小文字か数字）の 1～32 文字で指定してください。");
            }

            if (IdpProvider.ReservedIds.Contains(entry.Id, StringComparer.Ordinal))
            {
                throw new InvalidOperationException($"{label}:Id に予約された名前（{string.Join("・", IdpProvider.ReservedIds)}）は使えません。");
            }

            if (!seen.Add(entry.Id))
            {
                throw new InvalidOperationException($"IdentityProviders の Id が重複しています（{entry.Id}）。");
            }

            label = $"IdentityProviders[{entry.Id}]";
            if (entry.DisplayName.Length is < 1 or > 64 || entry.DisplayName.Any(char.IsControl))
            {
                throw new InvalidOperationException($"{label}:DisplayName は 1～64 文字で、制御文字を含めないでください。");
            }

            var isOidc = entry.Protocol.Equals(BridgeOptions.OidcMode, StringComparison.Ordinal);
            var isSaml = entry.Protocol.Equals(BridgeOptions.SamlMode, StringComparison.Ordinal);
            if (!isOidc && !isSaml)
            {
                throw new InvalidOperationException($"{label}:Protocol は Oidc または Saml を指定してください。");
            }

            if ((isOidc && (entry.Oidc is null || entry.Saml is not null)) || (isSaml && (entry.Saml is null || entry.Oidc is not null)))
            {
                throw new InvalidOperationException($"{label} には、Protocol と同じ名前の設定（{entry.Protocol}）だけを書いてください。");
            }

            if (!(isOidc ? options.UsesOidcLogin : options.UsesSamlLogin))
            {
                throw new InvalidOperationException($"{label} は Protocol が {entry.Protocol} ですが、LoginModes に {entry.Protocol} がありません。使うなら LoginModes に追加し、使わないなら削除してください。");
            }
        }

        foreach (var provider in options.IdpProviders())
        {
            try
            {
                if (provider.Oidc is { } oidc)
                {
                    oidc.Validate(allowHttp);
                }
                else
                {
                    provider.Saml!.Validate(allowHttp);
                    SamlIdpKeys.CheckStatic(provider.Saml);
                    // SP の秘密鍵も起動時に読めることを確かめる（パスワード違い・期限切れを最初のログインまで遅らせない）。
                    SamlSpKeys.Load(provider.Saml).Dispose();
                }
            }
            catch (InvalidOperationException ex) when (!provider.IsLegacy)
            {
                throw new InvalidOperationException($"IdentityProviders[{provider.Id}]: {ex.Message}");
            }
        }

        CheckConflicts(options.IdpProviders());
    }
}
