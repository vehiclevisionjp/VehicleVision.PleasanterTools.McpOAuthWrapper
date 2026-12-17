namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public enum IdpResolveStatus
{
    Success,
    // 理由は利用者に区別して見せない（未登録・曖昧・無効・ロック・期限・API 禁止・値の不備）。内部ログの Reason だけで区別する。
    Failed
}

// Reason は内部ログ用の分類で、クレームの値・メール・トークンは含めない。
public sealed record IdpResolveResult(IdpResolveStatus Status, PleasanterUser? User, string Reason);

/// <summary>
/// IdP の結果（署名検証済みのクレームの値）を Users の 1 行に対応付け、利用できる状態か毎回確かめる共通の層。
/// OIDC と SAML（NameID）が同じ規則を使う。利用者の自動作成・Users の更新はしない（読み取りだけ）。
/// </summary>
public sealed class IdpUserResolver(BridgeOptions options, IPleasanterIdentityStore identities, IPleasanterUserStore users)
{
    private const int MaxValueLength = 256;

    public async Task<IdpResolveResult> ResolveAsync(IReadOnlyCollection<string> values, IdpMatchOptions match, CancellationToken cancellationToken)
    {
        // 1 つだけ、重複なく含まれること。複数の値があるときにどれかを選ぶと、なりすましの余地が生まれる。
        var distinct = values.Where(v => !string.IsNullOrWhiteSpace(v)).Distinct(StringComparer.Ordinal).ToList();
        if (distinct.Count == 0)
        {
            return Fail("対応付けの値がない");
        }

        if (distinct.Count > 1)
        {
            return Fail("対応付けの値が複数ある");
        }

        var value = distinct[0].Trim();
        if (match.StripEmailDomain)
        {
            var at = value.IndexOf('@');
            if (at <= 0 || at != value.LastIndexOf('@'))
            {
                return Fail("メール形式ではない（StripEmailDomain）");
            }

            value = value[..at];
        }

        if (value.Length is 0 or > MaxValueLength || value.Any(char.IsControl))
        {
            return Fail("対応付けの値が不正");
        }

        // 複数の IdP が同じ列を使うときの名前空間。接頭辞なしの値は、この IdP の照合には使わない。
        var row = await identities.FindAsync(options.TenantId, match.Column, match.ValuePrefix + value, match.CaseInsensitive, cancellationToken);
        if (row is null)
        {
            // 0 件と複数件を、DB の照会だけでは区別しない（どちらも拒否）。
            return Fail("Users に一意に対応する行がない");
        }

        // 状態は API キーモードと同じ列で読み直す（無効・ロックアウト・利用期限）。API 禁止は UserSettings の DisableApi。
        var user = await users.FindByIdAsync(row.TenantId, row.UserId, cancellationToken);
        if (user is null || user.TenantId != options.TenantId)
        {
            return Fail("Users を読み直せない");
        }

        if (!user.CanUseApi(options.DatabaseNow))
        {
            return Fail("無効・ロック・利用期限のいずれか");
        }

        if (PasswordCredential.IsApiDisabled(row.UserSettings))
        {
            return Fail("利用者の API 禁止");
        }

        return new(IdpResolveStatus.Success, user, "成功");
    }

    private static IdpResolveResult Fail(string reason) => new(IdpResolveStatus.Failed, null, reason);
}
