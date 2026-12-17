using System.Data.Common;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

public enum TotpStatus
{
    Verified,
    // 利用者が Pleasanter で TOTP を未登録（または無効）。ラッパーは登録も再発行もしない。
    NotRegistered,
    Invalid,
    // 使用済みの時間窓（最後に通った窓以前）のコード。
    Replayed,
    Limited,
    // 秘密を読めない（列が無い・接続の権限不足など）。
    Unavailable
}

/// <summary>
/// Pleasanter 登録済みの TOTP の検証部。API キーモード（#298）が使い、ID／パスワードモード（#239）からも同じ入口で使える。
/// 利用者ごとの試行制限・未登録の拒否・使用済みの時間窓の再利用の拒否までを担う（クライアント IP の制限は呼び出し側）。
/// 状態へ持つのは利用者ごとの「最後に通った時間窓の番号」だけで、秘密もコードも保存・記録しない。
/// </summary>
public sealed class TotpVerifier(ITotpSecretStore store, IBridgeState state, LoginGuard guard, TotpOptions options,
    ILogger<TotpVerifier> logger, TimeProvider? time = null)
{
    public async Task<TotpStatus> VerifyAsync(int tenantId, int userId, string? code, CancellationToken cancellationToken)
    {
        var userKey = $"totp-user:{tenantId}:{userId}";
        if (!await guard.TryAttemptKeyAsync(userKey, options.MaxAttemptsPerUser, cancellationToken))
        {
            return TotpStatus.Limited;
        }

        TotpSecret? secret;
        try
        {
            secret = await store.FindAsync(tenantId, userId, cancellationToken);
        }
        catch (DbException ex)
        {
            // 例外の本文は出さない。SecretKey 列が無い DB（1.4 系の古い版）や、接続の権限不足が主な原因。
            logger.LogError("TOTP の秘密を読めません（{Type}）。Users の SecretKey・EnableSecretKey 列が無い版でないか、TotpConnectionString の権限を確認してください。", ex.GetType().Name);
            return TotpStatus.Unavailable;
        }

        if (secret is not { Enabled: true } || string.IsNullOrEmpty(secret.SecretKey))
        {
            return TotpStatus.NotRegistered;
        }

        var key = TotpCode.DecodeBase32(secret.SecretKey);
        if (key is null)
        {
            logger.LogError("TOTP の秘密の形式が不正です（UserId {UserId}）。", userId);
            return TotpStatus.Unavailable;
        }

        var step = TotpCode.Verify(key, code, (time ?? TimeProvider.System).GetUtcNow(), options.DriftSteps);
        if (step is not { } matched)
        {
            return TotpStatus.Invalid;
        }

        // 同じ時間窓（またはそれ以前）のコードは再利用として拒否する。
        if (!await state.TryAdvanceStepAsync($"totp-step:{tenantId}:{userId}", matched, cancellationToken))
        {
            return TotpStatus.Replayed;
        }

        // 成功した試行の 1 回分だけを戻す。過去の失敗は残し、成功で制限を回避させない。
        await guard.ReleaseKeyAsync(userKey, cancellationToken);
        return TotpStatus.Verified;
    }
}
