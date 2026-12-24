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

    // 対応表（#430）があればそれだけで、なければ列の照合で、Users の 1 行を決める。
    public Task<IdpResolveResult> ResolveAsync(IReadOnlyCollection<string> values, IdpMatchOptions match,
        IReadOnlyDictionary<string, int> mappings, CancellationToken cancellationToken)
        => mappings.Count > 0 ? ResolveMappedAsync(values, mappings, cancellationToken) : ResolveAsync(values, match, cancellationToken);

    // 識別子は加工せず（前後の空白も落とさず）、大文字小文字を区別して表と突き合わせる。
    private async Task<IdpResolveResult> ResolveMappedAsync(IReadOnlyCollection<string> values,
        IReadOnlyDictionary<string, int> mappings, CancellationToken cancellationToken)
    {
        var distinct = values.Where(v => !string.IsNullOrWhiteSpace(v)).Distinct(StringComparer.Ordinal).ToList();
        if (distinct.Count != 1)
        {
            return Fail(distinct.Count == 0 ? "対応付けの値がない" : "対応付けの値が複数ある");
        }

        if (!mappings.TryGetValue(distinct[0], out var userId))
        {
            return Fail("対応表（UserMappings）に登録がない");
        }

        var row = await identities.FindByUserIdAsync(options.TenantId, userId, cancellationToken);
        return row is null ? Fail("対応表の UserId がテナントの Users にない") : await CheckStateAsync(row, cancellationToken);
    }

    // ログアウト（SLO。#464）の対象の利用者。ログインと同じ対応付けを使うが、利用できる状態かは問わない（無効にした利用者のトークンも失効させる）。
    public async Task<IdentityRow?> FindForLogoutAsync(string value, IdpMatchOptions match, IReadOnlyDictionary<string, int> mappings,
        CancellationToken cancellationToken)
    {
        if (mappings.Count > 0)
        {
            return mappings.TryGetValue(value, out var userId) ? await identities.FindByUserIdAsync(options.TenantId, userId, cancellationToken) : null;
        }

        var normalized = value.Trim();
        if (match.StripEmailDomain)
        {
            var at = normalized.IndexOf('@');
            if (at <= 0 || at != normalized.LastIndexOf('@'))
            {
                return null;
            }

            normalized = normalized[..at];
        }

        return normalized.Length is 0 or > MaxValueLength || normalized.Any(char.IsControl)
            ? null
            : await identities.FindAsync(options.TenantId, match.Column, match.ValuePrefix + normalized, match.CaseInsensitive, cancellationToken);
    }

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

        return await CheckStateAsync(row, cancellationToken);
    }

    // 複数の候補（Windows の別名。#461）を通して、Users の 1 人に決める。どれかの候補が曖昧、または候補が別々の人を指せば拒否する。
    // 候補の順で先勝ちにしない（別名の形で別人が当たる構成を、黙って通さないため）。
    public async Task<IdpResolveResult> ResolveAnyAsync(IReadOnlyCollection<string> candidates, IdpMatchOptions match, CancellationToken cancellationToken)
    {
        IdentityRow? found = null;
        foreach (var candidate in candidates.Distinct(StringComparer.Ordinal))
        {
            var value = candidate.Trim();
            if (value.Length is 0 or > MaxValueLength || value.Any(char.IsControl))
            {
                return Fail("対応付けの値が不正");
            }

            var rows = await identities.FindMatchesAsync(options.TenantId, match.Column, match.ValuePrefix + value, match.CaseInsensitive, cancellationToken);
            if (rows.Count > 1 || (rows.Count == 1 && found is not null && found.UserId != rows[0].UserId))
            {
                return Fail("Users に一意に対応する行がない");
            }

            if (rows.Count == 1)
            {
                found = rows[0];
            }
        }

        return found is null ? Fail("Users に一意に対応する行がない") : await CheckStateAsync(found, cancellationToken);
    }

    private async Task<IdpResolveResult> CheckStateAsync(IdentityRow row, CancellationToken cancellationToken)
    {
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
